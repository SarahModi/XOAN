#pragma once

#include "credential.hpp"
#include <algorithm>
#include <cctype>
#include <cstddef>
#include <fstream>
#include <sstream>
#include <stdexcept>
#include <string>
#include <string_view>
#include <unordered_set>
#include <utility>
#include <vector>

namespace xoan {

namespace detail {

inline std::string to_lower_ascii(std::string_view input) {
    std::string out(input);
    for (char& ch : out) {
        ch = static_cast<char>(
            std::tolower(static_cast<unsigned char>(ch)));
    }
    return out;
}

inline std::string trim_whitespace(std::string_view input) {
    std::size_t start = 0;
    while (start < input.size() &&
           std::isspace(static_cast<unsigned char>(input[start]))) {
        ++start;
    }
    std::size_t end = input.size();
    while (end > start &&
           std::isspace(static_cast<unsigned char>(input[end - 1]))) {
        --end;
    }
    return std::string(input.substr(start, end - start));
}

// Zeroize temporary std::string buffers used while parsing password columns
inline void wipe_temp_string(std::string& s) noexcept {
    if (!s.empty()) {
        volatile char* p = s.data();
        for (std::size_t i = 0; i < s.size(); ++i) {
            p[i] = '\0';
        }
    }
    s.clear();
}

inline bool is_ipv4_address(std::string_view host) noexcept {
    if (host.empty()) {
        return false;
    }
    int dots = 0;
    bool has_digit = false;
    for (char ch : host) {
        if (ch == '.') {
            ++dots;
        } else if (std::isdigit(static_cast<unsigned char>(ch))) {
            has_digit = true;
        } else {
            return false;
        }
    }
    return has_digit && dots == 3;
}

// RFC-4180 finite-state CSV parser (handles quoted commas, "" escapes, CRLF/LF)
inline std::vector<std::vector<std::string>> parse_rfc4180(std::string_view content) {
    // Strip UTF-8 BOM (0xEF 0xBB 0xBF) if present on Windows/Excel exports
    if (content.size() >= 3 &&
        static_cast<unsigned char>(content[0]) == 0xEF &&
        static_cast<unsigned char>(content[1]) == 0xBB &&
        static_cast<unsigned char>(content[2]) == 0xBF) {
        content.remove_prefix(3);
    }

    std::vector<std::vector<std::string>> rows;
    std::vector<std::string> current_row;
    std::string current_field;
    bool in_quotes = false;

    for (std::size_t i = 0; i < content.size(); ++i) {
        const char ch = content[i];

        if (in_quotes) {
            if (ch == '"') {
                // Escaped quote ("") inside a quoted field -> single literal "
                if (i + 1 < content.size() && content[i + 1] == '"') {
                    current_field.push_back('"');
                    ++i;
                } else {
                    in_quotes = false;
                }
            } else {
                current_field.push_back(ch);
            }
        } else {
            if (ch == '"') {
                in_quotes = true;
            } else if (ch == ',') {
                current_row.push_back(std::move(current_field));
                current_field.clear();
            } else if (ch == '\r') {
                // Skip \r; let the following \n commit the row (or commit if lone \r)
                if (i + 1 >= content.size() || content[i + 1] != '\n') {
                    current_row.push_back(std::move(current_field));
                    current_field.clear();
                    if (!current_row.empty()) {
                        rows.push_back(std::move(current_row));
                        current_row.clear();
                    }
                }
            } else if (ch == '\n') {
                current_row.push_back(std::move(current_field));
                current_field.clear();
                // Ignore completely blank trailing lines
                if (!(current_row.size() == 1 && current_row[0].empty())) {
                    rows.push_back(std::move(current_row));
                }
                current_row.clear();
            } else {
                current_field.push_back(ch);
            }
        }
    }

    // Flush final row if file does not end with a newline
    if (!current_field.empty() || !current_row.empty()) {
        current_row.push_back(std::move(current_field));
        if (!(current_row.size() == 1 && current_row[0].empty())) {
            rows.push_back(std::move(current_row));
        }
    }

    return rows;
}

} // namespace detail

// Collapses raw URLs into canonical root domains:
//   "https://netbanking.hdfcbank.com/login" -> "hdfcbank.com"
//   "https://www.irctc.co.in/nget/"         -> "irctc.co.in"
//   "http://192.168.1.1/login.html"         -> "192.168.1.1"
//   "android://pkg@hash==/"                 -> "android:pkg"
inline std::string extract_root_domain(std::string_view raw_url) {
    std::string uri = detail::to_lower_ascii(detail::trim_whitespace(raw_url));
    if (uri.empty()) {
        return "unknown";
    }

    // Handle Android Credential Manager / Chrome app URIs
    constexpr std::string_view kAndroidPrefix = "android://";
    if (uri.rfind(kAndroidPrefix, 0) == 0) {
        std::string_view body = std::string_view(uri).substr(kAndroidPrefix.size());
        const std::size_t slash = body.find('/');
        if (slash != std::string_view::npos) {
            body = body.substr(0, slash);
        }
        const std::size_t at = body.find('@');
        if (at != std::string_view::npos) {
            std::string_view left = body.substr(0, at);
            std::string_view right = body.substr(at + 1);
            // Package names contain dots (e.g., com.application.zomato)
            body = (left.find('.') != std::string_view::npos) ? left : right;
        }
        return "android:" + std::string(body);
    }

    // Strip scheme (http://, https://)
    const std::size_t scheme_end = uri.find("://");
    if (scheme_end != std::string::npos) {
        uri.erase(0, scheme_end + 3);
    }

    // Strip path, query string, or fragment
    const std::size_t path_start = uri.find_first_of("/?#");
    if (path_start != std::string::npos) {
        uri.erase(path_start);
    }

    // Strip optional userinfo (user@host) and port (:8080)
    const std::size_t at_pos = uri.rfind('@');
    if (at_pos != std::string::npos) {
        uri.erase(0, at_pos + 1);
    }
    const std::size_t port_pos = uri.find(':');
    if (port_pos != std::string::npos) {
        uri.erase(port_pos);
    }

    if (detail::is_ipv4_address(uri)) {
        return uri;
    }

    // Split host into labels on '.'
    std::vector<std::string_view> labels;
    std::size_t start = 0;
    while (start <= uri.size()) {
        const std::size_t dot = uri.find('.', start);
        if (dot == std::string::npos) {
            labels.push_back(std::string_view(uri).substr(start));
            break;
        }
        labels.push_back(std::string_view(uri).substr(start, dot - start));
        start = dot + 1;
    }

    if (labels.size() <= 2) {
        return uri;
    }

    // Common two-part public suffixes so "irctc.co.in" does not collapse to "co.in"
    static const std::unordered_set<std::string> kTwoPartSuffixes = {
        "co.in", "gov.in", "nic.in", "ac.in", "org.in", "net.in",
        "co.uk", "org.uk", "ac.uk", "gov.uk",
        "com.au", "net.au", "org.au",
        "co.jp", "co.nz", "com.sg"
    };

    const std::string last_two =
        std::string(labels[labels.size() - 2]) + "." +
        std::string(labels[labels.size() - 1]);

    if (kTwoPartSuffixes.count(last_two) > 0 && labels.size() >= 3) {
        return std::string(labels[labels.size() - 3]) + "." + last_two;
    }

    return last_two;
}

// Loads a browser CSV export from disk into normalized CredentialEntry records
inline std::vector<CredentialEntry> load_browser_csv(const std::string& file_path) {
    std::ifstream file(file_path, std::ios::binary);
    if (!file.is_open()) {
        throw std::runtime_error("Could not open CSV file: " + file_path);
    }

    std::ostringstream buffer;
    buffer << file.rdbuf();
    std::string raw_content = buffer.str();

    auto rows = detail::parse_rfc4180(raw_content);
    detail::wipe_temp_string(raw_content);

    if (rows.empty()) {
        return {};
    }

    // Dynamically map header columns so Chrome, Edge, Firefox, and Safari all work
    int name_idx = -1;
    int url_idx  = -1;
    int user_idx = -1;
    int pass_idx = -1;

    for (std::size_t col = 0; col < rows[0].size(); ++col) {
        const std::string header =
            detail::to_lower_ascii(detail::trim_whitespace(rows[0][col]));
        if (header == "name" || header == "title") {
            name_idx = static_cast<int>(col);
        } else if (header == "url" || header == "website") {
            url_idx = static_cast<int>(col);
        } else if (header == "username" || header == "login" || header == "email") {
            user_idx = static_cast<int>(col);
        } else if (header == "password") {
            pass_idx = static_cast<int>(col);
        }
    }

    if (url_idx < 0 || pass_idx < 0) {
        throw std::runtime_error("CSV missing required 'url' or 'password' column");
    }

    std::vector<CredentialEntry> entries;
    entries.reserve(rows.size() - 1);

    for (std::size_t r = 1; r < rows.size(); ++r) {
        auto& row = rows[r];
        const int max_needed = std::max({name_idx, url_idx, user_idx, pass_idx});
        if (static_cast<int>(row.size()) <= max_needed) {
            for (auto& cell : row) {
                detail::wipe_temp_string(cell);
            }
            continue;
        }

        CredentialEntry entry;
        entry.raw_url     = detail::trim_whitespace(row[url_idx]);
        entry.root_domain = extract_root_domain(entry.raw_url);
        entry.username    = (user_idx >= 0) ? detail::trim_whitespace(row[user_idx]) : "";

        const std::string parsed_name =
            (name_idx >= 0) ? detail::trim_whitespace(row[name_idx]) : "";
        entry.service_name = parsed_name.empty() ? entry.root_domain : parsed_name;

        // Move secret into SecureBuffer, then immediately scrub the temporary CSV cell
        entry.password = SecureBuffer(row[pass_idx]);
        detail::wipe_temp_string(row[pass_idx]);

        if (!entry.password.empty()) {
            entries.push_back(std::move(entry));
        }
    }

    return entries;
}

} // namespace xoan