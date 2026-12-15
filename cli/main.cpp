#include "../core/passgen.hpp"
#include "../core/triage_engine.hpp"
#include <cstdio>
#include <fstream>
#include <iostream>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#ifndef _WIN32
    #include <termios.h>
    #include <unistd.h>
#endif

namespace {

// Reads a line from stdin with terminal echo disabled so typed/pasted secrets
// are not displayed on screen or saved in visible terminal scrollback
std::string read_secret_line() {
    std::string input;
#ifdef _WIN32
    HANDLE h_stdin = GetStdHandle(STD_INPUT_HANDLE);
    DWORD original_mode = 0;
    const bool has_console = (h_stdin != INVALID_HANDLE_VALUE) &&
                             (GetConsoleMode(h_stdin, &original_mode) != 0);
    if (has_console) {
        SetConsoleMode(h_stdin, original_mode & ~ENABLE_ECHO_INPUT);
    }
    std::getline(std::cin, input);
    if (has_console) {
        SetConsoleMode(h_stdin, original_mode);
        std::cout << "\n";
    }
#else
    termios old_tio{};
    const bool has_tty = (tcgetattr(STDIN_FILENO, &old_tio) == 0);
    if (has_tty) {
        termios new_tio = old_tio;
        new_tio.c_lflag &= ~static_cast<tcflag_t>(ECHO);
        tcsetattr(STDIN_FILENO, TCSANOW, &new_tio);
    }
    std::getline(std::cin, input);
    if (has_tty) {
        tcsetattr(STDIN_FILENO, TCSANOW, &old_tio);
        std::cout << "\n";
    }
#endif
    return input;
}

// Copies a password view directly to the OS clipboard without std::string copies
bool copy_to_clipboard(std::string_view text) {
#ifdef _WIN32
    if (!OpenClipboard(nullptr)) {
        return false;
    }
    if (!EmptyClipboard()) {
        CloseClipboard();
        return false;
    }

    HGLOBAL h_mem = GlobalAlloc(GMEM_MOVEABLE, text.size() + 1);
    if (h_mem == nullptr) {
        CloseClipboard();
        return false;
    }

    char* dst = static_cast<char*>(GlobalLock(h_mem));
    if (dst == nullptr) {
        GlobalFree(h_mem);
        CloseClipboard();
        return false;
    }

    if (!text.empty()) {
        std::memcpy(dst, text.data(), text.size());
    }
    dst[text.size()] = '\0';
    GlobalUnlock(h_mem);

    // Once SetClipboardData succeeds, Windows owns h_mem (do NOT GlobalFree it)
    if (SetClipboardData(CF_TEXT, h_mem) == nullptr) {
        char* wipe_ptr = static_cast<char*>(GlobalLock(h_mem));
        if (wipe_ptr != nullptr) {
            SecureZeroMemory(wipe_ptr, text.size() + 1);
            GlobalUnlock(h_mem);
        }
        GlobalFree(h_mem);
        CloseClipboard();
        return false;
    }

    CloseClipboard();
    return true;
#elif defined(__APPLE__)
    FILE* pipe = popen("pbcopy", "w");
    if (!pipe) {
        return false;
    }
    std::fwrite(text.data(), 1, text.size(), pipe);
    return pclose(pipe) == 0;
#else
    FILE* pipe = popen("wl-copy 2>/dev/null || xclip -selection clipboard 2>/dev/null", "w");
    if (!pipe) {
        return false;
    }
    std::fwrite(text.data(), 1, text.size(), pipe);
    return pclose(pipe) == 0;
#endif
}

void clear_clipboard() {
#ifdef _WIN32
    if (OpenClipboard(nullptr)) {
        EmptyClipboard();
        CloseClipboard();
    }
#else
    copy_to_clipboard("");
#endif
}

// Writes an RFC-4180 escaped CSV field straight to the stream with zero allocations
void write_csv_field(std::ostream& out, std::string_view field) {
    bool needs_quotes = false;
    for (char ch : field) {
        if (ch == ',' || ch == '"' || ch == '\n' || ch == '\r') {
            needs_quotes = true;
            break;
        }
    }
    if (!needs_quotes) {
        out.write(field.data(), static_cast<std::streamsize>(field.size()));
        return;
    }
    out.put('"');
    for (char ch : field) {
        if (ch == '"') {
            out.put('"');
        }
        out.put(ch);
    }
    out.put('"');
}

// Exports only Updated credentials in browser-importable CSV format
bool export_updated_csv(const std::vector<xoan::RescueAction>& plan,
                        const std::string& out_path) {
    std::ofstream out(out_path, std::ios::binary);
    if (!out.is_open()) {
        return false;
    }

    out << "name,url,username,password\n";
    for (const auto& action : plan) {
        if (action.status != xoan::ActionStatus::Updated) {
            continue;
        }
        write_csv_field(out, action.service_name);
        out.put(',');
        write_csv_field(out, "https://" + action.root_domain);
        out.put(',');
        write_csv_field(out, action.username);
        out.put(',');
        write_csv_field(out, action.suggested_password.view());
        out.put('\n');
    }
    return out.good();
}

// Exports a non-secret audit log of account statuses (contains zero passwords)
bool export_status_summary(const std::vector<xoan::RescueAction>& plan,
                           const std::string& out_path) {
    std::ofstream out(out_path);
    if (!out.is_open()) {
        return false;
    }

    out << "XOAN CREDENTIAL RESCUE SUMMARY (NO PASSWORDS INCLUDED)\n"
        << "=====================================================\n\n";

    for (std::size_t i = 0; i < plan.size(); ++i) {
        const auto& a = plan[i];
        std::string_view status_label = "PENDING";
        if (a.status == xoan::ActionStatus::Updated) {
            status_label = "UPDATED";
        } else if (a.status == xoan::ActionStatus::Ignored) {
            status_label = "IGNORED";
        }

        out << (i + 1) << ". [" << status_label << "] "
            << "[" << xoan::to_string(a.tier) << "] "
            << a.service_name << " (" << a.root_domain << ")"
            << " | User: " << a.username << "\n";
    }
    return out.good();
}

} // namespace

int main(int argc, char* argv[]) {
    try {
        std::string csv_path;
        if (argc >= 2) {
            csv_path = argv[1];
        } else {
            std::cout << "Enter path to browser password CSV: ";
            std::getline(std::cin, csv_path);
            csv_path = xoan::detail::trim_whitespace(csv_path);
        }

        if (csv_path.empty()) {
            std::cerr << "Error: No CSV path provided.\n";
            return 1;
        }

        // Strip surrounding quotes if user dragged-and-dropped a file path into terminal
        if (csv_path.size() >= 2 &&
    ((csv_path.front() == '"' && csv_path.back() == '"') ||
     (csv_path.front() == '\'' && csv_path.back() == '\''))) {
    csv_path = csv_path.substr(1, csv_path.size() - 2);
}

        std::cout << "\n[Optional] Enter a known breached password to flag (input hidden, or press Enter to skip): ";
        std::string breached_hint = read_secret_line();

        // 1. Ingest, deduplicate, triage, and generate CSPRNG replacements
        auto raw_entries = xoan::load_browser_csv(csv_path);
        const std::size_t raw_count = raw_entries.size();

        auto entries = xoan::deduplicate_entries(std::move(raw_entries));
        auto plan = xoan::run_triage(entries, breached_hint);
        xoan::detail::wipe_temp_string(breached_hint);
        xoan::populate_rescue_passwords(plan);

        std::size_t crit_count = 0;
        std::size_t high_count = 0;
        std::size_t low_count  = 0;
        for (const auto& a : plan) {
            if (a.tier == xoan::ImpactTier::Critical) ++crit_count;
            else if (a.tier == xoan::ImpactTier::High) ++high_count;
            else ++low_count;
        }

        std::cout << "\n========================================\n"
                  << "  XOAN CREDENTIAL TRIAGE COMPLETE\n"
                  << "========================================\n"
                  << "  Raw CSV rows:        " << raw_count << "\n"
                  << "  Unique accounts:     " << entries.size() << "\n"
                  << "  Accounts to rescue:  " << plan.size()
                  << " (Critical: " << crit_count
                  << ", High: " << high_count
                  << ", Low: " << low_count << ")\n"
                  << "========================================\n";

        if (plan.empty()) {
            std::cout << "\nNo reused or breached passwords detected.\n";
            return 0;
        }

        // 2. Interactive step-by-step rescue loop
        bool copied_during_session = false;
        bool quit_early = false;

        for (std::size_t i = 0; i < plan.size() && !quit_early; ++i) {
            auto& action = plan[i];
            bool advance = false;

            while (!advance) {
                std::cout << "\n----------------------------------------\n"
                          << "Account " << (i + 1) << " of " << plan.size()
                          << "  [" << xoan::to_string(action.tier) << "]\n"
                          << "Service:      " << action.service_name << " (" << action.root_domain << ")\n"
                          << "Username:     " << action.username << "\n"
                          << "Blast Radius: Shared across " << (action.shared_account_count + 1) << " accounts\n"
                          << "Change URL:   " << action.action_url << "\n"
                          << "New Password: " << action.suggested_password.view() << "\n"
                          << "----------------------------------------\n"
                          << "[c] Copy password   [r] Regenerate   [p] Passphrase\n"
                          << "[u] Mark Updated    [s] Skip later   [i] Ignore account   [q] Finish\n"
                          << "Choice: ";

                std::string cmd;
                if (!std::getline(std::cin, cmd)) {
                    quit_early = true;
                    break;
                }
                cmd = xoan::detail::to_lower_ascii(xoan::detail::trim_whitespace(cmd));

                if (cmd == "c") {
                    if (copy_to_clipboard(action.suggested_password.view())) {
                        copied_during_session = true;
                        std::cout << ">> Copied to clipboard.\n";
                    } else {
                        std::cout << ">> Clipboard unavailable; copy the password shown above.\n";
                    }
                } else if (cmd == "r") {
                    const std::size_t len = (action.tier == xoan::ImpactTier::Critical) ? 20 : 18;
                    action.suggested_password = xoan::generate_strong_password(len);
                    std::cout << ">> Generated new random password.\n";
                } else if (cmd == "p") {
                    action.suggested_password = xoan::generate_passphrase(3, '-');
                    std::cout << ">> Switched to 3-word passphrase.\n";
                } else if (cmd == "u") {
                    action.status = xoan::ActionStatus::Updated;
                    std::cout << ">> Marked UPDATED.\n";
                    advance = true;
                } else if (cmd == "s" || cmd.empty()) {
                    action.status = xoan::ActionStatus::Pending;
                    std::cout << ">> Skipped (kept Pending).\n";
                    advance = true;
                } else if (cmd == "i") {
                    action.status = xoan::ActionStatus::Ignored;
                    std::cout << ">> Marked IGNORED.\n";
                    advance = true;
                } else if (cmd == "q") {
                    quit_early = true;
                    advance = true;
                } else {
                    std::cout << ">> Unknown option. Enter c, r, p, u, s, i, or q.\n";
                }
            }
        }

        // 3. Tally results & export reports
        std::size_t updated_count = 0;
        std::size_t pending_count = 0;
        std::size_t ignored_count = 0;
        for (const auto& a : plan) {
            if (a.status == xoan::ActionStatus::Updated) ++updated_count;
            else if (a.status == xoan::ActionStatus::Ignored) ++ignored_count;
            else ++pending_count;
        }

        std::cout << "\n========================================\n"
                  << "  SESSION SUMMARY\n"
                  << "========================================\n"
                  << "  Updated: " << updated_count
                  << " | Pending: " << pending_count
                  << " | Ignored: " << ignored_count << "\n";

        const std::string summary_file = "xoan_rescue_report.txt";
        if (export_status_summary(plan, summary_file)) {
            std::cout << "  Saved status checklist -> " << summary_file << "\n";
        }

        if (updated_count > 0) {
            const std::string updated_csv = "xoan_updated_credentials.csv";
            if (export_updated_csv(plan, updated_csv)) {
                std::cout << "  Saved updated logins   -> " << updated_csv << "\n"
                          << "  [!] Import " << updated_csv
                          << " into your vault and delete the plaintext file afterward.\n";
            }
        }

        if (copied_during_session) {
            std::cout << "\nClear clipboard before exiting? [y/N]: ";
            std::string clear_ans;
            std::getline(std::cin, clear_ans);
            clear_ans = xoan::detail::to_lower_ascii(xoan::detail::trim_whitespace(clear_ans));
            if (clear_ans == "y" || clear_ans == "yes") {
                clear_clipboard();
                std::cout << ">> Clipboard cleared.\n";
            }
        }

        std::cout << "========================================\n";
    } catch (const std::exception& ex) {
        std::cerr << "Error: " << ex.what() << "\n";
        return 1;
    }

    return 0;
}
