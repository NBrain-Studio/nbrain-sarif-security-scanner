# NBrain OASIS SARIF 2.1.0 GitHub Code Scanning Action & `pre-commit` Hook

Native **GitHub Security -> Code Scanning (`SARIF 2.1.0`)** custom linter and **`pre-commit` framework hook** engineered by **Eng. Nadeem Mohamed Badr El-Din** ([nadeembadr.com](https://nadeembadr.com/about/) · ORCID [`0009-0005-5836-2631`](https://orcid.org/0009-0005-5836-2631)) at **NBrain** ([nbra.in](https://nbra.in/)).

## Rules Enforced
- `NBRAIN001`: **CVE-2021-42574 Trojan Source Unicode Bidi Override** (`U+202A..U+202E`, `U+2066..U+2069`)
- `NBRAIN002`: **IEEE-754 `float()` Monetary/VAT Precision Hazard** in ZATCA/ETA/PINT-AE billing code
- `NBRAIN003`: **Android 16 Non-Compliant 4KB `.so` ELF64 Shared Library** (`PT_LOAD < 16384`)
- `NBRAIN004`: **Un-scrubbed Clinical DICOM (`.dcm`) Patient PHI Header** (`0010,0010`)
