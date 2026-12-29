#!/usr/bin/env python3
"""Writes the pages of docs/attestation from practices.json, and checks them.

    python3 scripts/attestation.py                     # write the pages
    python3 scripts/attestation.py --check             # fail if a page is out of date or evidence is missing
    python3 scripts/attestation.py --ism ISM_catalog.json   # also compare the words of the ISM with those of ASD

Change practices.json, never the pages. See scripts/check-ism-matrix.py for where the ISM comes from.
"""

import argparse
import collections
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
FOLDER = ROOT / "docs/attestation"
WORDS = {"yes": "Yes", "partly": "Partly", "no": "**No**", "buyer": "Does not apply, or up to you"}


def page(data, framework):
    rows = framework["rows"]
    counts = collections.Counter(row["status"] for row in rows)
    lines = [
        f"# {framework['name']}",
        "",
        f"What Gantry does for each, as of {data['assessed']}. {data['by']} See [the statement](README.md).",
        "",
        "| Yes | Partly | No | Does not apply |",
        "| :---: | :---: | :---: | :---: |",
        f"| {counts['yes']} | {counts['partly']} | {counts['no']} | {counts['buyer']} |",
        "",
        f"The words of the practices are from [the source]({framework['source']})"
        + (" by ASD, under [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/)." if framework["key"] == "ism" else ", shortened."),
        "",
        "| Number | Practice | Gantry | How, and where to see it | What is missing |",
        "| :--- | :--- | :--- | :--- | :--- |",
    ]
    for row in rows:
        evidence = ", ".join(f"[{Path(it).name}](../../{it})" for it in row["evidence"])
        how = " ".join(it for it in (row["how"], evidence) if it)
        lines.append(f"| {row['id']} | {row['practice']} | {WORDS[row['status']]} | {how} | {row['gap']} |")
    lines += ["", "<!-- Written by scripts/attestation.py from practices.json. -->", ""]
    return "\n".join(lines)


def faults(data, catalog):
    for framework in data["frameworks"]:
        numbers = [row["id"] for row in framework["rows"]]
        for number, times in collections.Counter(numbers).items():
            if times > 1:
                yield f"{number} is there {times} times"
        for row in framework["rows"]:
            for path in row["evidence"]:
                if not (ROOT / path).exists():
                    yield f"{row['id']}: the evidence {path} does not exist"
            if row["status"] == "yes" and not row["evidence"]:
                yield f"{row['id']} says yes without evidence"
            if row["status"] in ("no", "partly") and not (row["gap"] or row["how"]):
                yield f"{row['id']} does not say what is missing"
        if catalog and framework["key"] == "ism":
            for row in framework["rows"]:
                if catalog.get(row["id"]) != row["practice"]:
                    yield f"{row['id']} has other words in the ISM now: {catalog.get(row['id'])}"


def ism(path):
    def text_of(part):
        own = [part.get("prose", "")] if part.get("name") in ("statement", "item") else []
        return own + [text for inner in part.get("parts", []) for text in text_of(inner)]

    def controls(group):
        for control in group.get("controls", []):
            yield control["id"].upper(), " ".join(" ".join(t for p in control.get("parts", []) for t in text_of(p)).split())
        for inner in group.get("groups", []):
            yield from controls(inner)

    return dict(controls(json.loads(Path(path).read_text(encoding="utf-8"))["catalog"]))


def main():
    options = argparse.ArgumentParser(description="Writes the pages of docs/attestation, and checks them.")
    options.add_argument("--check", action="store_true")
    options.add_argument("--ism")
    chosen = options.parse_args()
    data = json.loads((FOLDER / "practices.json").read_text(encoding="utf-8"))
    wrong = list(faults(data, ism(chosen.ism) if chosen.ism else None))
    for framework in data["frameworks"]:
        path, text = FOLDER / f"{framework['key']}.md", page(data, framework)
        if not chosen.check:
            path.write_text(text, encoding="utf-8")
        elif not path.exists() or path.read_text(encoding="utf-8") != text:
            wrong.append(f"{path.relative_to(ROOT)} is out of date")
        counts = collections.Counter(row["status"] for row in framework["rows"])
        print(f"{framework['key']}: {len(framework['rows'])} practices, {dict(counts)}")
    print("\n".join(wrong) or "Everything fits.")
    return bool(wrong)


if __name__ == "__main__":
    sys.exit(main())
