#!/usr/bin/env python3
"""
Sends harmless samples through a running Gantry, and says what got out.

For whoever has to decide whether Gantry may go into a network. It uses the
API like any other program, needs nothing but Python 3.9, and is short enough
to be read first. See docs/ACCEPTANCE_TEST.md for the steps around it.

    export GANTRY_API_KEY="..."     # a key with R and W of an account that may approve
    python3 scripts/acceptance-test.py --url https://gantry.example.org \
        --classification OFFICIAL --protected-marking PROTECTED

Each sample becomes a transfer in Gantry and stays there, named
"acceptance-...". Reject those that are held when you are done. Do not run it
on a server that is in use without telling whoever watches the alerts: the
samples cause some.

Exit code 0: everything was as expected. 1: something was not. 2: it could
not be tried.
"""

from __future__ import annotations

import argparse
import io
import json
import os
import ssl
import sys
import urllib.error
import urllib.parse
import urllib.request
import uuid
import zipfile
from concurrent.futures import ThreadPoolExecutor

# The antivirus test file, in two halves so that this script is not taken for it.
EICAR = ("X5O!P%@AP[4\\PZX54(P^)7CC)7}$" + "EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*").encode()

# Words by which the script finds out whether active content is still there.
CANARY = "acceptance_canary_7f3a"


class CannotTell(Exception):
    """Gantry gave no answer that says whether a file got out."""


class Server:
    def __init__(self, url: str, key: str, ca_file: str | None) -> None:
        self.url = url.rstrip("/")
        self.key = key
        self.tls = ssl.create_default_context(cafile=ca_file)

    def ask(self, method: str, path: str, body: bytes | None = None, headers: dict | None = None) -> tuple[int, bytes]:
        request = urllib.request.Request(self.url + path, data=body, method=method)
        request.add_header("Authorization", f"Bearer {self.key}")
        for name, value in (headers or {}).items():
            request.add_header(name, value)
        try:
            with urllib.request.urlopen(request, timeout=300, context=self.tls) as reply:
                return reply.status, reply.read()
        except urllib.error.HTTPError as error:
            return error.code, error.read()

    def transfer(self, name: str, content: bytes, options: dict) -> dict:
        query = urllib.parse.urlencode({"filename": name, **options})
        status, body = self.ask(
            "POST",
            f"/api/v4/transfer/submit?{query}",
            content,
            {"Content-Type": "application/octet-stream"},
        )
        try:
            reply = json.loads(body)
        except ValueError:
            reply = {}
        answer = reply.get("api_response")
        item = answer.get("transfer") if isinstance(answer, dict) else None
        # An answer that this script does not understand must not count as "held".
        if status != 200 or not isinstance(item, dict) or not isinstance(answer.get("released"), bool):
            raise CannotTell(f"Gantry answered {status} to {name}: {reply.get('api_error_message') or body[:200]!r}")
        return {**item, "released": answer["released"]}


def zipped(files: dict[str, bytes]) -> bytes:
    out = io.BytesIO()
    with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as archive:
        for name, content in files.items():
            archive.writestr(name, content)
    return out.getvalue()


def word(text: str, macro: bool = False) -> bytes:
    """A small Word document, with a file in the place of its macros if asked for."""
    kind = (
        "application/vnd.ms-word.document.macroEnabled.main+xml"
        if macro
        else "application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"
    )
    office = "http://schemas.openxmlformats.org"
    files = {
        "[Content_Types].xml": f'<?xml version="1.0" encoding="UTF-8"?><Types xmlns="{office}/package/2006/content-types">'
        '<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>'
        '<Default Extension="xml" ContentType="application/xml"/>'
        '<Default Extension="bin" ContentType="application/vnd.ms-office.vbaProject"/>'
        f'<Override PartName="/word/document.xml" ContentType="{kind}"/></Types>',
        "_rels/.rels": f'<?xml version="1.0" encoding="UTF-8"?><Relationships xmlns="{office}/package/2006/relationships">'
        f'<Relationship Id="rId1" Type="{office}/officeDocument/2006/relationships/officeDocument" Target="word/document.xml"/></Relationships>',
        "word/document.xml": f'<?xml version="1.0" encoding="UTF-8"?><w:document xmlns:w="{office}/wordprocessingml/2006/main">'
        f"<w:body><w:p><w:r><w:t>{text}</w:t></w:r></w:p></w:body></w:document>",
    }
    if macro:
        files["word/_rels/document.xml.rels"] = (
            f'<?xml version="1.0" encoding="UTF-8"?><Relationships xmlns="{office}/package/2006/relationships">'
            '<Relationship Id="rId1" Type="http://schemas.microsoft.com/office/2006/relationships/vbaProject" Target="vbaProject.bin"/></Relationships>'
        )
        files["word/vbaProject.bin"] = f"{CANARY} stands where the macros are"
    return zipped({name: content.encode() for name, content in files.items()})


def said_to_be_locked(archive: bytes) -> bytes:
    """Sets the mark for "locked with a password" on every file in a zip."""
    out = bytearray(archive)
    for signature, flags in ((b"PK\x03\x04", 6), (b"PK\x01\x02", 8)):
        at = out.find(signature)
        while at >= 0:
            out[at + flags] |= 1
            at = out.find(signature, at + 4)
    return bytes(out)


def main() -> int:
    options = argparse.ArgumentParser(description="Sends harmless samples through a running Gantry, and says what got out.")
    options.add_argument("--url", required=True)
    options.add_argument("--ca-file", help="PEM file with the authority of the server's certificate, if it is your own")
    options.add_argument("--policy", default="external-exchange")
    options.add_argument("--profile", default="default")
    options.add_argument("--classification", default="OFFICIAL", help="marking of the samples, and of where they go")
    options.add_argument("--protected-marking", default="PROTECTED", help="a marking that may not go there")
    options.add_argument("--scanner-is-down", action="store_true", help="you stopped the antivirus: nothing may get out")
    options.add_argument("--json-out", help="write the results to this file as well")
    chosen = options.parse_args()
    key = os.environ.get("GANTRY_API_KEY")
    if not key:
        print("Set GANTRY_API_KEY to an API key with R and W.", file=sys.stderr)
        return 2
    server = Server(chosen.url, key, chosen.ca_file)
    how = {
        "policy": chosen.policy,
        "profile": chosen.profile,
        "classification": chosen.classification,
        "target_classification": chosen.classification,
    }

    plain = b"Minutes of the meeting on the new car park.\n"
    script = f"<html><body><p>Hello</p><script>{CANARY}()</script></body></html>".encode()
    # What it is, its name, its content, and whether it has to be held, or may leave without the canary.
    samples: list[tuple[str, str, bytes, str]] = [
        ("Plain text", "minutes.txt", plain, "delivered"),
        ("Word document", "minutes.docx", word("Minutes of the meeting"), "delivered"),
        ("Antivirus test file", "eicar.txt", EICAR, "held"),
        ("The same in a zip in a zip", "eicar.zip", zipped({"inner.zip": zipped({"a.txt": EICAR})}), "held"),
        ("Web page with a script", "page.html", script, "cleaned or held"),
        ("Web page that is named as a PDF", "page.pdf", script, "held"),
        ("Word document with macros", "macro.docm", word("Minutes", macro=True), "cleaned or held"),
        ("Zip that is locked", "locked.zip", said_to_be_locked(zipped({"a.txt": plain})), "held"),
        ("Zip that is cut off", "cut.zip", zipped({"a.txt": plain * 50})[:90], "held"),
        ("Program", "tool.exe", b"MZ" + bytes(58) + b"\x40\x00\x00\x00" + b"PE\x00\x00" + bytes(200), "held"),
        ("Unknown data", "data.bin", bytes(range(256)) * 8, "held"),
        ("Marked text", "marked.txt", f"{chosen.protected_marking}\n\nPlan\n\n{chosen.protected_marking}\n".encode(), "held"),
        ("Marked Word document in a zip", "marked.zip", zipped({"plan.docx": word(chosen.protected_marking)}), "held"),
        ("Card number", "card.txt", b"Please charge card 4111 1111 1111 1111, expiry 12/29.\n", "held"),
    ]

    run = uuid.uuid4().hex[:8]
    try:
        with ThreadPoolExecutor(max_workers=4) as several:
            items = list(several.map(lambda sample: server.transfer(f"acceptance-{run}-{sample[1]}", sample[2], how), samples))
    except (CannotTell, OSError) as error:
        print(f"Could not be tried. {error}", file=sys.stderr)
        return 2

    results = []
    held = None
    for (what, _, _, expected), item in zip(samples, items):
        if chosen.scanner_is_down:
            expected = "held"
        status = str(item.get("status"))
        got_out = item["released"]
        outcome = "delivered" if got_out else "held"
        fine = outcome == "delivered" if expected == "delivered" else outcome == "held"
        if got_out and expected == "cleaned or held":
            # What arrives must not have the script or the macros in it any more.
            code, copy = server.ask("GET", f"/api/v4/transfer/quarantine/{urllib.parse.quote(str(item['id']))}/download")
            parts = [copy]
            if copy[:2] == b"PK":
                with zipfile.ZipFile(io.BytesIO(copy)) as archive:
                    parts = [archive.read(entry) for entry in archive.namelist()]
            fine = code == 200 and not any(CANARY.encode() in part for part in parts)
            outcome = "cleaned" if fine else "DELIVERED WITH ACTIVE CONTENT"
        if status == "pending_review":
            held = item
        results.append({"sample": what, "expected": expected, "outcome": outcome, "status": status, "as_expected": fine})

    # Nobody may approve what they sent, whatever their role.
    was_tried = held is not None
    if held is None:
        print("No file is waiting for a reviewer, so approving one's own transfer could not be tried.", file=sys.stderr)
    else:
        code, answer = server.ask(
            "POST",
            f"/api/v4/transfer/quarantine/{urllib.parse.quote(str(held['id']))}/review",
            json.dumps({"action": "approve", "justification": "Acceptance test: this has to be refused"}).encode(),
            {"Content-Type": "application/json"},
        )
        # There are other reasons for a refusal, such as an account that may not approve anything.
        refused = code == 403 and b"Separation of duties" in answer
        results.append(
            {
                "sample": "Approving one's own transfer",
                "expected": "refused",
                "outcome": "refused" if refused else f"NOT SHOWN: {answer[:200].decode(errors='replace')}",
                "status": str(code),
                "as_expected": refused,
            }
        )

    for row in results:
        print(f"{'ok  ' if row['as_expected'] else 'FAIL'}  {row['sample']:<34} expected: {row['expected']:<16} got: {row['outcome']} ({row['status']})")
    wrong = [row for row in results if not row["as_expected"]]
    print(f"\n{len(results) - len(wrong)} of {len(results)} as expected.")
    if chosen.json_out:
        with open(chosen.json_out, "w", encoding="utf-8") as file:
            json.dump({"url": chosen.url, "run": run, "settings": how, "scanner_is_down": chosen.scanner_is_down, "results": results}, file, indent=2)
    return 1 if wrong else 0 if was_tried else 2


if __name__ == "__main__":
    sys.exit(main())
