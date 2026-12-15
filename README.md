\# XOAN — Automated Credential Rescue \& Zero-Knowledge Vault



XOAN solves \*\*brownfield credential compromise\*\*: helping everyday users with hundreds of accumulated accounts recover quickly when a heavily reused password is exposed in a breach.



\## Phase 1: Core C++ Triage \& CSPRNG Engine (Complete)



\* \*\*Memory-Safe Secret Handling (`core/secure\_buffer.hpp`):\*\* Move-only RAII buffer that blocks accidental copies and scrubs plaintext secrets from heap memory using `SecureZeroMemory` (Windows) or `volatile` writes with compiler barriers (POSIX).

\* \*\*RFC-4180 Browser CSV Parser (`core/csv\_parser.hpp`):\*\* Finite-state parser supporting Chrome, Edge, Firefox, and Safari exports—handling quoted commas, escaped quotes, UTF-8 BOMs, and multi-part public suffix domain normalization (`co.in`, `gov.in`, `co.uk`).

\* \*\*Reuse \& Blast-Radius Triage (`core/triage\_engine.hpp`):\*\* Deduplicates same-site noise, clusters exact password matches and structural mutations via non-allocating FNV-1a hashing, and ranks accounts by real-world impact (Primary Email \& Banking first).

\* \*\*OS-Backed Password Generator (`core/passgen.hpp`):\*\* Generates unambiguous high-entropy passwords and passphrases directly from kernel entropy (`BCryptGenRandom` / `arc4random\_buf` / `getrandom`) with rejection sampling to avoid modulo bias.

\* \*\*Interactive Rescue CLI (`cli/main.cpp`):\*\* Terminal workflow with echo-suppressed breach input, clipboard integration, and browser-importable CSV export.



\## Build \& Run (Windows / MinGW)



```bash

g++ -std=c++17 -O2 -Wall -Wextra cli/main.cpp -lbcrypt -luser32 -o xoan.exe

./xoan.exe tests/sample\_export.csv

