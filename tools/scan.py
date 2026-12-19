#!/usr/bin/env python3
"""Local-only heuristic inventory, not a vulnerability verdict or source rewrite."""
import argparse
import json
import os
from pathlib import Path
import re

RULES = [
    ("RSA", r"\bRSA\b|\brsa\.|\bRS256\b|\bRSA_PKCS1\w*", "Review role: key establishment versus signature; do not auto-replace."),
    ("ECDSA/ECDH", r"\bECDSA\b|\bECDH\b|\becdsa\.|\becdh\.|\bES256\b", "Review post-quantum migration and protocol compatibility."),
    ("SHA-256", r"\bsha[-_]?256\b|\bsha256\.\w+", "General hash use is not automatically unsafe; check for direct password hashing."),
    ("SHA-1/MD5", r"\bsha[-_]?1\b|\bmd5\b", "Review security-sensitive use and migrate where appropriate."),
]
EXTENSIONS = {".py", ".js", ".ts", ".tsx", ".jsx", ".go", ".rs", ".java", ".cs", ".c", ".cpp", ".h", ".php", ".rb", ".mjs", ".cjs"}
SKIP = {".git", "node_modules", "vendor", "dist", "build", ".venv", "__pycache__"}


def scan(root):
    findings = []
    skipped = 0
    for folder, dirs, files in os.walk(root, followlinks=False):
        dirs[:] = sorted(d for d in dirs if d not in SKIP and not (Path(folder) / d).is_symlink())
        for name in sorted(files):
            path = Path(folder) / name
            if path.suffix.lower() not in EXTENSIONS or path.is_symlink():
                continue
            try:
                if not path.is_file() or path.stat().st_size > 1024 * 1024:
                    skipped += 1
                    continue
                text = path.read_text(encoding="utf-8")
            except (OSError, UnicodeError):
                skipped += 1
                continue
            for line_no, line in enumerate(text.splitlines(), 1):
                for label, pattern, guidance in RULES:
                    if re.search(pattern, line, re.IGNORECASE):
                        findings.append({"file": str(path.relative_to(root)), "line": line_no, "algorithm": label, "guidance": guidance})
    return {"schema": "kw-inventory-v0", "method": "heuristic-text-match", "skipped_files": skipped, "findings": findings}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path)
    args = parser.parse_args()
    if not args.directory.is_dir():
        parser.error("directory does not exist")
    print(json.dumps(scan(args.directory), indent=2))


if __name__ == "__main__":
    main()
