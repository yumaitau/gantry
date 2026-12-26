#!/usr/bin/env python3
"""Make crates/gantry-server/src/common_passwords.bin, the passwords that nobody may choose.

It has the first 8 bytes of the SHA-1 of each, in order, so that the words themselves are not in Gantry.

    curl -O https://raw.githubusercontent.com/danielmiessler/SecLists/master/Passwords/Common-Credentials/10k-most-common.txt
    python3 scripts/common-passwords.py 10k-most-common.txt
"""

import hashlib
import pathlib
import sys

words = {line.strip().lower() for line in open(sys.argv[1], encoding="utf-8") if line.strip()}
prints = sorted(hashlib.sha1(word.encode()).digest()[:8] for word in words)
out = pathlib.Path(__file__).parent.parent / "crates/gantry-server/src/common_passwords.bin"
out.write_bytes(b"".join(prints))
print(f"{len(prints)} passwords in {out}")
