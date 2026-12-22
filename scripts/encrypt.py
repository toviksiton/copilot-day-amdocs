#!/usr/bin/env python3
"""Prompt privately and send the password to Node through an anonymous pipe."""
import getpass
from pathlib import Path
import subprocess
import sys
import warnings

if len(sys.argv) != 2:
    sys.exit("Usage: python3 scripts/encrypt.py /private/path/source.html")

if not sys.stdin.isatty():
    sys.exit("Run this helper in an interactive terminal so the password can be hidden.")
warnings.simplefilter("error", getpass.GetPassWarning)
password = getpass.getpass("Encryption password: ")
confirmation = getpass.getpass("Confirm password: ")
if not password or password != confirmation:
    sys.exit("Passwords must be nonempty and match.")
if "\r" in password or "\n" in password:
    sys.exit("Passwords cannot contain line breaks.")
result = subprocess.run(
    ["node", str(Path(__file__).with_name("encrypt.mjs")), sys.argv[1]],
    input=password.encode("utf-8"),
    check=False,
)
password = confirmation = ""
sys.exit(result.returncode)
