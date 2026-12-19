#!/usr/bin/env python3
"""Reject staged/tracked files that look like private infrastructure data or secrets.
Run by pre-commit and CI. Defence in depth - does not replace gitleaks."""
import re
import subprocess
import sys

BAD_NAMES = re.compile(r"(^|/)(config\.yaml|state\.json|.*\.pem|.*\.key|\.env)$|(^|/)(audit|backups|inventory|reports)/|discovery-.*\.json")
PRIVATE_IP = re.compile(r"\b(10\.\d{1,3}\.\d{1,3}\.\d{1,3}|192\.168\.\d{1,3}\.\d{1,3}|172\.(1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3})\b")
SECRET = re.compile(r"(PVEAPIToken=\S+=\S{8,}|-----BEGIN [A-Z ]*PRIVATE KEY-----|(?i:(secret|password|token)\s*[:=]\s*['\"][^'\"\s]{12,}['\"]))")
SELF = "scripts/check_repo_safety.py"


def files():
    out = subprocess.run(["git", "ls-files", "--cached", "-z"], capture_output=True, text=True, check=True).stdout
    return [f for f in out.split("\0") if f]


def main() -> int:
    bad = []
    for f in files():
        if BAD_NAMES.search(f) and not f.endswith(".example.yaml"):
            bad.append(f"{f}: private-looking file")
            continue
        if f == SELF:
            continue
        try:
            text = open(f, errors="ignore").read()
        except OSError:
            continue
        if PRIVATE_IP.search(text):
            bad.append(f"{f}: private IP address")
        if SECRET.search(text):
            bad.append(f"{f}: secret-like string")
    for b in bad:
        print("BLOCKED:", b, file=sys.stderr)
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
