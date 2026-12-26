#!/usr/bin/env python3
"""Compare the controls in docs/ISM_CONTROLS_MATRIX.md with the ISM as ASD publishes it.

ASD changes the ISM every three months. Get the current one, and see which rows need another look:

    curl -O https://raw.githubusercontent.com/AustralianCyberSecurityCentre/ism-oscal/main/ISM_catalog.json
    python3 scripts/check-ism-matrix.py ISM_catalog.json
"""

import json
import pathlib
import re
import sys

MATRIX = pathlib.Path(__file__).parent.parent / "docs/ISM_CONTROLS_MATRIX.md"


def text_of(part):
    """The words of a control, of which lists are parts of their own."""
    own = [part.get("prose", "")] if part.get("name") in ("statement", "item") else []
    return own + [text for inner in part.get("parts", []) for text in text_of(inner)]


def controls_in(group):
    for control in group.get("controls", []):
        words = [text for part in control.get("parts", []) for text in text_of(part)]
        yield control["id"].upper(), " ".join(" ".join(words).split())
        yield from controls_in(control)
    for inner in group.get("groups", []):
        yield from controls_in(inner)


catalog = json.load(open(sys.argv[1], encoding="utf-8"))["catalog"]
current = dict(controls_in(catalog))
rows = re.findall(r"^\| (ISM-\d{4}) \| (.*?) \|", MATRIX.read_text(encoding="utf-8"), re.M)
wrong = 0
for number, words in rows:
    now = current.get(number)
    if now == words:
        continue
    wrong += 1
    print(f"{number} {'has other words now' if now else 'is gone'}:\n  - {words}\n  + {now}")
print(f"{len(rows) - wrong} of {len(rows)} controls are as in the ISM {catalog['metadata']['version']}")
sys.exit(bool(wrong) or not rows)
