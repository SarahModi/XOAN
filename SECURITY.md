\# Security Policy



XOAN is an early-stage, student-built open-source tool (v1.0). \*\*It has not undergone a third-party security audit yet.\*\* Treat it accordingly and review the source before trusting it with real credentials.



\## Supported Versions



| Surface | Status |

| :--- | :--- |

| CLI v1.0.x (`C++17`, Windows) | Actively maintained |

| XOAN Web (`main` branch, GitHub Pages) | Actively maintained |

| Phase 2 Encrypted Vault (`docs/VAULT\_SPEC.md`) | Spec only — not implemented |



\## Reporting a Vulnerability



Please do not open public issues for real security bugs (parser exploits, CSPRNG flaws, CSP bypasses, XSS, or secret leaks).



Report privately via GitHub Security Advisories:

\- Go to `https://github.com/SarahModi/XOAN/security/advisories/new`

\- Include steps to reproduce, affected file/version, and expected vs. actual behavior.



I’m a solo student maintainer, so expect an initial acknowledgment within a few days rather than a formal enterprise SLA. Responsible findings will be credited in release notes if you want attribution.



\## Threat Model (Phase 1)



\### In Scope (What XOAN Is Built to Handle)

\- \*\*No network exfiltration:\*\* Neither the C++ CLI nor XOAN Web sends credentials, filenames, or telemetry to any server. XOAN Web ships a strict `<meta>` Content Security Policy (`connect-src 'none'`).

\- \*\*Memory hygiene (CLI):\*\* Password buffers in the C++17 CLI use a move-only RAII `SecureBuffer` (`SecureZeroMemory` / `volatile` clearing) to reduce dead-store elimination risk, and Win32 clipboard cleanup runs strictly on error paths after ownership transfers.

\- \*\*Unbiased generation:\*\* Password/passphrase generation uses OS CSPRNG APIs (`BCryptGenRandom` on Windows, `getrandom` on Linux) or `crypto.getRandomValues` in the browser, using rejection sampling and Fisher-Yates shuffling rather than naive modulo (`%`).

\- \*\*Safe parsing:\*\* Finite-state RFC-4180 CSV parsing avoids naive comma splitting and handles quoted commas, escaped quotes, and UTF-8 BOMs without executing spreadsheet formulas or HTML.

\- \*\*Sanitized demos:\*\* `tests/demo.csv` contains synthetic accounts only.



\### Known Limitations \& Out of Scope

\- \*\*Plaintext output files (CLI):\*\* If you mark accounts as updated in the Phase 1 CLI, `xoan\_rescue\_report.txt` and `xoan\_updated\_credentials.csv` are written in \*\*plaintext\*\* to your local disk. Delete or re-import and shred them after finishing a session. Encrypted persistent storage is scoped for Phase 2.

\- \*\*Browser memory limits (Web):\*\* JavaScript strings are immutable and garbage-collected; XOAN Web cannot provide deterministic `SecureZeroMemory`-style wiping like C++. Closing the tab clears active state, and nothing is written to `localStorage`, `sessionStorage`, or `IndexedDB`.

\- \*\*Compromised endpoint:\*\* Malware, keyloggers, malicious browser extensions, screen-recording software, and compromised OS accounts are out of scope.

\- \*\*No breach database lookup:\*\* Offline leaked-password flagging only compares entries against a password you manually type into the prompt. It does not query Have I Been Pwned or any external API.

\- \*\*No automated password changing:\*\* Sites rarely expose public password-change APIs, so password resets remain manual with human verification.

\- \*\*Static hosting header limits:\*\* GitHub Pages does not support custom HTTP response headers, so `frame-ancestors` cannot be enforced via `<meta>` CSP tags.



\## Verifying Builds Yourself

\- \*\*CLI release binaries:\*\* Check the published SHA-256 hash on the GitHub Release page before running (`Get-FileHash xoan.exe -Algorithm SHA256` on Windows), or compile directly from source.

\- \*\*XOAN Web:\*\* Open DevTools → \*\*Network\*\* (or turn off Wi-Fi after page load) before loading any CSV to verify zero outbound requests.

