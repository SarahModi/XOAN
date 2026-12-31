# XOAN

**Forget your passwords.**

XOAN is an offline, zero-knowledge tool that sorts years of messy, reused passwords by risk and helps you replace them safely—right on your device, with no cloud.

- **Try in your browser (no install, zero uploads):** https://sarahmodi.github.io/XOAN/
- **Windows CLI Release (`v1.0`):** https://github.com/SarahModi/XOAN/releases

---

## Why I Built This

Most password advice assumes you're starting from scratch. If someone already has 1,000+ logins piled up over years on one leaked password, *"just use unique passwords"* isn't actionable advice—it's a mess.

XOAN is built for **after the mess already happened**: triage the highest-risk accounts first, shrink the blast radius fast, and work through the rest without uploading your CSV to a third-party server.

## What It Does Right Now (Phase 1)

- Parses exported browser password CSVs using an RFC-4180 parser and merges duplicate entries
- Detects exact password reuse **and** trailing mutations (like `Word@2019!`, `Word2024#`, `Word!99`)
- Optionally flags accounts matching a known leaked password you type in (hidden echo, strictly offline)
- Ranks accounts by impact tier: **Critical** (email, banking, gov/tax) → **High** → **Low**
- Generates fresh random passwords or passphrases + direct security links for 14 major sites (falls back to the saved login URL for the rest)

## What It Explicitly Doesn't Do

- No cloud, no accounts, no backend, no analytics
- No live breach-database checks (offline matching only)
- No auto-changer scripts (no reliable public APIs; resets stay manual and safer)
- Not an audited production vault yet (Phase 1 CLI exports updated results as plaintext; see `SECURITY.md`)

## Quick Start (Windows C++17 CLI)

```powershell
git clone [https://github.com/SarahModi/XOAN.git](https://github.com/SarahModi/XOAN.git)
cd XOAN
g++ -std=c++17 -O2 -Wall -Wextra cli/main.cpp -lbcrypt -luser32 -o xoan.exe
.\xoan.exe tests\demo.csv
```

`tests\demo.csv` contains 11 synthetic rows (10 unique accounts → 8 flagged for rescue: `Critical: 1`, `High: 0`, `Low: 7`) so you can test every feature before touching real data.

Clean up generated plaintext demo outputs when done:

```powershell
Remove-Item xoan_rescue_report.txt, xoan_updated_credentials.csv -ErrorAction SilentlyContinue
```

## Roadmap

- **Phase 1 (Shipped):** C++17 offline triage CLI + static zero-upload web version (GitHub Pages)
- **Phase 2A (Next):** Public encrypted vault spec & threat model (`docs/VAULT_SPEC.md`)
- **Phase 2B–2D (Planned):** Audited-primitive local vault (KEK/DEK key hierarchy, XChaCha20-Poly1305, encrypted `.xoanvault` backups) and mobile Expo interface

## Feedback & Bug Reports

- General ideas, critiques, or *"this UX feels weird"*: [GitHub Discussions](https://github.com/SarahModi/XOAN/discussions)
- Parser bugs or broken site links: [GitHub Issues](https://github.com/SarahModi/XOAN/issues)
- Security vulnerabilities: see [SECURITY.md](SECURITY.md)

## License

See [LICENSE](LICENSE). Built in public while learning—PRs, blunt reviews, and threat-model critiques are welcome.