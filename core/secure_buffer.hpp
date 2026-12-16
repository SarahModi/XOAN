#pragma once

#include "csv_parser.hpp"
#include <algorithm>
#include <cctype>
#include <cstddef>
#include <cstdint>
#include <string>
#include <string_view>
#include <unordered_map>
#include <utility>
#include <vector>

namespace xoan {

namespace detail {

// Non-allocating 64-bit FNV-1a hash over a string_view into SecureBuffer
inline std::uint64_t fnv1a_64(std::string_view data, bool lowercase = false) noexcept {
    constexpr std::uint64_t kOffsetBasis = 14695981039346656037ULL;
    constexpr std::uint64_t kPrime       = 1099511628211ULL;

    std::uint64_t hash = kOffsetBasis;
    for (char ch : data) {
        unsigned char byte = static_cast<unsigned char>(ch);
        if (lowercase) {
            byte = static_cast<unsigned char>(std::tolower(byte));
        }
        hash ^= static_cast<std::uint64_t>(byte);
        hash *= kPrime;
    }
    return hash;
}

// Strips trailing digits and symbols ("Horizon@1985!" -> "Horizon")
// Returns an empty view if the remaining base is shorter than 5 chars
inline std::string_view mutation_base_view(std::string_view pw) noexcept {
    std::size_t end = pw.size();
    while (end > 0) {
        const unsigned char ch = static_cast<unsigned char>(pw[end - 1]);
        if (std::isdigit(ch) || std::ispunct(ch)) {
            --end;
        } else {
            break;
        }
    }
    const std::string_view base = pw.substr(0, end);
    return (base.size() >= 5) ? base : std::string_view{};
}

inline bool contains_any(std::string_view haystack,
                       const std::vector<std::string_view>& needles) noexcept {
    for (std::string_view needle : needles) {
        if (haystack.find(needle) != std::string_view::npos) {
            return true;
        }
    }
    return false;
}

inline bool ends_with(std::string_view str, std::string_view suffix) noexcept {
    return str.size() >= suffix.size() &&
           str.compare(str.size() - suffix.size(), suffix.size(), suffix) == 0;
}

} // namespace detail

// Scores real-world blast radius so primary email, banking, and tax accounts surface first
inline ImpactTier classify_impact_tier(const CredentialEntry& entry) {
    const std::string domain = detail::to_lower_ascii(entry.root_domain);
    const std::string name   = detail::to_lower_ascii(entry.service_name);

    // Tier 3 (Critical): Primary email (password-reset root), banking, investments, tax/gov
    static const std::vector<std::string_view> kCriticalDomains = {
        "google.com", "gmail.com", "outlook.com", "hotmail.com", "live.com",
        "yahoo.com", "icloud.com", "apple.com", "proton.me", "protonmail.com",
        "zoho.com", "zoho.in", "hdfcbank.com", "icicibank.com", "sbi.co.in",
        "axisbank.com", "kotak.com", "zerodha.com", "groww.in", "upstox.com",
        "angelone.in", "paytm.com", "phonepe.com", "paypal.com", "stripe.com"
    };

    for (std::string_view crit : kCriticalDomains) {
        if (domain == crit) {
            return ImpactTier::Critical;
        }
    }

    if (detail::ends_with(domain, ".gov") ||
        detail::ends_with(domain, ".gov.in") ||
        detail::ends_with(domain, ".nic.in") ||
        detail::ends_with(domain, ".gov.uk") ||
        detail::contains_any(domain, {"bank", "finance", "invest", "tax"}) ||
        detail::contains_any(name,   {"bank", "netbanking", "tax", "demat"})) {
        return ImpactTier::Critical;
    }

    // Tier 2 (High): E-commerce with saved payment instruments, travel, primary identity/cloud
    static const std::vector<std::string_view> kHighKeywords = {
        "amazon.", "flipkart.com", "myntra.com", "irctc.co.in",
        "makemytrip.com", "linkedin.com", "github.com", "microsoft.com",
        "dropbox.com", "adobe.com"
    };

    if (detail::contains_any(domain, kHighKeywords)) {
        return ImpactTier::High;
    }

    // Tier 1 (Low): Food delivery, old forums, local router IPs, content platforms
    return ImpactTier::Low;
}

// Resolves the best available password-change or login URL without dead 404 links
inline std::string build_action_url(const CredentialEntry& entry) {
    if (entry.root_domain.rfind("android:", 0) == 0 ||
        detail::is_ipv4_address(entry.root_domain) ||
        entry.root_domain == "unknown") {
        return entry.raw_url;
    }

    static const std::unordered_map<std::string_view, std::string_view> kDirectResetUrls = {
        {"google.com",    "https://myaccount.google.com/signinoptions/password"},
        {"gmail.com",     "https://myaccount.google.com/signinoptions/password"},
        {"zoho.com",      "https://accounts.zoho.com/home#security/security_pwd"},
        {"zoho.in",       "https://accounts.zoho.in/home#security/security_pwd"},
        {"github.com",    "https://github.com/settings/security"},
        {"linkedin.com",  "https://www.linkedin.com/mypreferences/d/manage-by-type/security"},
        {"microsoft.com", "https://account.live.com/password/Change"},
        {"outlook.com",   "https://account.live.com/password/Change"},
        {"apple.com",     "https://appleid.apple.com/account/manage"},
        {"icloud.com",    "https://appleid.apple.com/account/manage"},
        {"amazon.in",     "https://www.amazon.in/gp/css/account/info/view.html"},
        {"amazon.com",    "https://www.amazon.com/gp/css/account/info/view.html"},
        {"flipkart.com",  "https://www.flipkart.com/account"},
        {"zerodha.com",   "https://console.zerodha.com/account/security"}
    };

    const auto it = kDirectResetUrls.find(entry.root_domain);
    if (it != kDirectResetUrls.end()) {
        return std::string(it->second);
    }

    // Fall back to the exact login URL saved by the browser instead of a guessed 404 path
    return !entry.raw_url.empty() ? entry.raw_url : ("https://" + entry.root_domain);
}

// Collapses duplicate browser rows for the exact same (root_domain, username, password)
inline std::vector<CredentialEntry> deduplicate_entries(
    std::vector<CredentialEntry>&& raw_entries) {
    std::vector<CredentialEntry> unique_entries;
    unique_entries.reserve(raw_entries.size());

    // Map (domain + '\0' + lowercase_username) -> indices in unique_entries
    std::unordered_map<std::string, std::vector<std::size_t>> seen_accounts;

    for (auto& entry : raw_entries) {
        const std::string account_key =
            entry.root_domain + '\0' + detail::to_lower_ascii(entry.username);

        auto& existing_indices = seen_accounts[account_key];
        bool is_duplicate = false;
        for (std::size_t idx : existing_indices) {
            if (unique_entries[idx].password == entry.password) {
                is_duplicate = true;
                break;
            }
        }

        if (!is_duplicate) {
            existing_indices.push_back(unique_entries.size());
            unique_entries.push_back(std::move(entry));
        } else {
            entry.password.wipe();
        }
    }

    return unique_entries;
}

// Runs full triage: classifies impact, detects exact & mutated reuse, and builds rescue list
// Optional known_breached_pw lets the user explicitly flag their leaked "famous password"
inline std::vector<RescueAction> run_triage(
    std::vector<CredentialEntry>& entries,
    std::string_view known_breached_pw = {}) {
    // 1. Score blast radius for every normalized entry
    for (auto& entry : entries) {
        entry.tier = classify_impact_tier(entry);
        entry.reuse_group_id = -1;
        entry.is_exact_match = false;
    }

    // 2. Index exact password hashes and structural mutation hashes without copying secrets
    std::unordered_map<std::uint64_t, std::vector<std::size_t>> exact_groups;
    std::unordered_map<std::uint64_t, std::vector<std::size_t>> skeleton_groups;

    for (std::size_t i = 0; i < entries.size(); ++i) {
        const std::string_view pw = entries[i].password.view();
        exact_groups[detail::fnv1a_64(pw, false)].push_back(i);

        const std::string_view base = detail::mutation_base_view(pw);
        if (!base.empty()) {
            skeleton_groups[detail::fnv1a_64(base, true)].push_back(i);
        }
    }

    const bool has_breached_hint = !known_breached_pw.empty();
    const std::uint64_t breached_exact_hash =
        has_breached_hint ? detail::fnv1a_64(known_breached_pw, false) : 0;
    const std::string_view breached_base =
        has_breached_hint ? detail::mutation_base_view(known_breached_pw) : std::string_view{};
    const std::uint64_t breached_skel_hash =
        !breached_base.empty() ? detail::fnv1a_64(breached_base, true) : 0;

    // 3. Assign reuse cluster IDs and collect prioritized RescueActions
    std::unordered_map<std::uint64_t, int> cluster_ids;
    int next_group_id = 0;

    struct RankedAction {
        RescueAction action;
        bool is_exact;
    };
    std::vector<RankedAction> ranked;

    for (std::size_t i = 0; i < entries.size(); ++i) {
        auto& entry = entries[i];
        const std::string_view pw = entry.password.view();
        const std::uint64_t e_hash = detail::fnv1a_64(pw, false);
        const std::size_t exact_count = exact_groups[e_hash].size();

        const std::string_view base = detail::mutation_base_view(pw);
        const bool has_skel = !base.empty();
        const std::uint64_t s_hash = has_skel ? detail::fnv1a_64(base, true) : 0;
        const std::size_t skel_count = has_skel ? skeleton_groups[s_hash].size() : 0;

        const bool matches_hint_exact =
            has_breached_hint && (e_hash == breached_exact_hash) && (pw == known_breached_pw);
        const bool matches_hint_skel =
            !breached_base.empty() && has_skel && (s_hash == breached_skel_hash);

        const bool is_compromised =
            (exact_count >= 2) || (skel_count >= 2) || matches_hint_exact || matches_hint_skel;

        if (!is_compromised) {
            continue;
        }

        // Anchor the group ID to the skeleton hash when available so exact + mutated join together
        const std::uint64_t cluster_key = (has_skel && skel_count >= 2) ? s_hash : e_hash;
        auto [it, inserted] = cluster_ids.try_emplace(cluster_key, next_group_id);
        if (inserted) {
            ++next_group_id;
        }

        entry.reuse_group_id = it->second;
        entry.is_exact_match = (exact_count >= 2) || matches_hint_exact;

        const std::size_t total_in_cluster = std::max(exact_count, skel_count);

        RescueAction action;
        action.service_name         = entry.service_name;
        action.root_domain          = entry.root_domain;
        action.username             = entry.username;
        action.action_url           = build_action_url(entry);
        action.tier                 = entry.tier;
        action.shared_account_count =
            (total_in_cluster > 1) ? static_cast<int>(total_in_cluster - 1) : 1;

        ranked.push_back(RankedAction{std::move(action), entry.is_exact_match});
    }

    // 4. Sort by Blast Radius (Critical -> Low), then cluster size, then exact vs mutation
    std::sort(ranked.begin(), ranked.end(), [](const RankedAction& a, const RankedAction& b) {
        if (a.action.tier != b.action.tier) {
            return a.action.tier > b.action.tier;
        }
        if (a.action.shared_account_count != b.action.shared_account_count) {
            return a.action.shared_account_count > b.action.shared_account_count;
        }
        if (a.is_exact != b.is_exact) {
            return a.is_exact > b.is_exact;
        }
        return a.action.root_domain < b.action.root_domain;
    });

    std::vector<RescueAction> rescue_plan;
    rescue_plan.reserve(ranked.size());
    for (auto& item : ranked) {
        rescue_plan.push_back(std::move(item.action));
    }

    return rescue_plan;
}

} // namespace xoan
