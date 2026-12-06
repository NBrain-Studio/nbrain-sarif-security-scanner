"""Deterministic OASIS SARIF 2.1.0 Security & Compliance Scanner for GitHub Code Scanning & Pre-Commit."""
from __future__ import annotations

import argparse
import hashlib
import json
import re
import struct
import sys
from pathlib import Path
from typing import Any

RULES = [
    {
        "id": "NBRAIN001",
        "name": "TrojanSourceBidiOverride",
        "shortDescription": {"text": "CVE-2021-42574 Trojan Source Unicode Bidirectional Control Character"},
        "fullDescription": {"text": "Detects unescaped Unicode bidirectional override/isolate codepoints (U+202A..U+202E, U+2066..U+2069) capable of spoofing RTL/Arabic source code review."},
        "helpUri": "https://nbra.in/solutions",
        "defaultConfiguration": {"level": "error"},
    },
    {
        "id": "NBRAIN002",
        "name": "MonetaryFloatPrecisionHazard",
        "shortDescription": {"text": "IEEE-754 Floating-Point Arithmetic on VAT / Invoice Monetary Field"},
        "fullDescription": {"text": "Detects float() conversion on VAT, tax, or invoice total variables violating ZATCA/ETA/PINT-AE exact Decimal ROUND_HALF_UP mandates."},
        "helpUri": "https://nadeembadr.com/solutions/zatca-phase-2-erp/",
        "defaultConfiguration": {"level": "warning"},
    },
    {
        "id": "NBRAIN003",
        "name": "Android4KbElfViolation",
        "shortDescription": {"text": "Non-Compliant 4KB ELF64 Shared Library (Android 16 Requires 16KB PT_LOAD)"},
        "fullDescription": {"text": "Detects 64-bit ELF .so native libraries with PT_LOAD p_align < 16384 bytes (0x4000)."},
        "helpUri": "https://nadeembadr.com/solutions/flutter-enterprise-apps/",
        "defaultConfiguration": {"level": "error"},
    },
    {
        "id": "NBRAIN004",
        "name": "UnscrubbedDicomHeaderPhi",
        "shortDescription": {"text": "Raw Clinical DICOM File Committed with Potential Patient PHI"},
        "fullDescription": {"text": "Detects raw DICM magic headers at offset 128 containing unredacted PatientName (0010,0010) group tags."},
        "helpUri": "https://nadeembadr.com/solutions/medical-ai-computer-vision/",
        "defaultConfiguration": {"level": "error"},
    },
]

FLOAT_TAX_RX = re.compile(r"\bfloat\s*\(\s*[a-zA-Z_]*(?:vat|tax|invoice|subtotal|halala|piastre)[a-zA-Z0-9_]*\s*\)", re.I)
BIDI_CPS = set(range(0x202A, 0x202F)) | set(range(0x2066, 0x206A))


def _line_fingerprint(rule_id: str, rel_uri: str, line_no: int, snippet: str) -> str:
    raw = f"{rule_id}:{rel_uri}:{line_no}:{snippet.strip()}".encode("utf-8", errors="replace")
    return hashlib.sha256(raw).hexdigest()[:32]


def scan_path(target_root: Path) -> list[dict[str, Any]]:
    findings: list[dict[str, Any]] = []
    files = [target_root] if target_root.is_file() else [
        p for p in target_root.rglob("*")
        if p.is_file() and ".git" not in p.parts and "__pycache__" not in p.parts
    ]
    base_dir = target_root if target_root.is_dir() else target_root.parent

    for fpath in files:
        rel_uri = str(fpath.relative_to(base_dir)).replace("\\", "/")
        suffix = fpath.suffix.lower()

        if suffix == ".so":
            data = fpath.read_bytes()
            if len(data) >= 64 and data[:4] == b"\x7fELF" and data[4] == 2:
                e_phoff = struct.unpack_from("<Q", data, 32)[0]
                e_phentsize, e_phnum = struct.unpack_from("<HH", data, 54)
                for idx in range(e_phnum):
                    off = e_phoff + idx * e_phentsize
                    if off + 56 <= len(data):
                        p_type = struct.unpack_from("<I", data, off)[0]
                        p_align = struct.unpack_from("<Q", data, off + 48)[0]
                        if p_type == 1 and (p_align < 16384 or p_align % 16384 != 0):
                            findings.append({
                                "ruleId": "NBRAIN003",
                                "uri": rel_uri,
                                "line": 1,
                                "col": 1,
                                "message": f"ELF64 PT_LOAD segment alignment is {p_align} bytes (< 16384 required for Android 16).",
                            })
                            break
            continue

        if suffix == ".dcm":
            data = fpath.read_bytes()
            if len(data) > 140 and data[128:132] == b"DICM" and b"\x10\x00\x10\x00" in data[132:4096]:
                findings.append({
                    "ruleId": "NBRAIN004",
                    "uri": rel_uri,
                    "line": 1,
                    "col": 1,
                    "message": "DICOM file contains PatientName tag (0010,0010); scrub PHI before committing.",
                })
            continue

        if suffix in (".py", ".js", ".ts", ".tsx", ".java", ".rs", ".go", ".php", ".cs", ".dart", ".json", ".yaml", ".yml"):
            try:
                txt = fpath.read_text(encoding="utf-8")
            except Exception:
                continue
            for line_no, line in enumerate(txt.splitlines(), start=1):
                for col_no, ch in enumerate(line, start=1):
                    if ord(ch) in BIDI_CPS:
                        findings.append({
                            "ruleId": "NBRAIN001",
                            "uri": rel_uri,
                            "line": line_no,
                            "col": col_no,
                            "message": f"Trojan Source Unicode bidi control U+{ord(ch):04X} detected.",
                        })
                m = FLOAT_TAX_RX.search(line)
                if m:
                    findings.append({
                        "ruleId": "NBRAIN002",
                        "uri": rel_uri,
                        "line": line_no,
                        "col": m.start() + 1,
                        "message": f"IEEE-754 float() used on monetary/VAT expression `{m.group(0)}`; use Decimal ROUND_HALF_UP.",
                    })

    return findings


def render_sarif_210(findings: list[dict[str, Any]]) -> dict[str, Any]:
    results = []
    for f in findings:
        results.append({
            "ruleId": f["ruleId"],
            "message": {"text": f["message"]},
            "locations": [
                {
                    "physicalLocation": {
                        "artifactLocation": {"uri": f["uri"]},
                        "region": {"startLine": f["line"], "startColumn": f["col"]},
                    }
                }
            ],
            "partialFingerprints": {
                "primaryLocationLineHash": _line_fingerprint(f["ruleId"], f["uri"], f["line"], f["message"])
            },
        })

    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "NBrain MENA Sovereign & Clinical SARIF Scanner",
                        "version": "1.0.0",
                        "informationUri": "https://github.com/NBrain-Studio/nbrain-sarif-security-scanner",
                        "organization": "NBrain (https://nbra.in) — Eng. Nadeem Mohamed Badr El-Din",
                        "rules": RULES,
                    }
                },
                "results": results,
            }
        ],
    }


def main() -> None:
    parser = argparse.ArgumentParser(description="NBrain SARIF 2.1.0 & Pre-Commit Security Scanner")
    parser.add_argument("target", nargs="?", default=".")
    parser.add_argument("--sarif-out", help="Write SARIF 2.1.0 JSON report to path")
    parser.add_argument("--fail-on-findings", action="store_true")
    args = parser.parse_args()

    findings = scan_path(Path(args.target).resolve())
    sarif_doc = render_sarif_210(findings)
    if args.sarif_out:
        Path(args.sarif_out).write_text(json.dumps(sarif_doc, indent=2), encoding="utf-8")
    else:
        print(json.dumps(sarif_doc, indent=2))

    if args.fail_on_findings and findings:
        sys.exit(1)


if __name__ == "__main__":
    main()
