#!/usr/bin/env python3
"""
Runs a Gantry image as a server in use, with an antivirus and a mail server next to it, and takes them away.

    packaging/test/end-to-end.py <image> [--from <older image>] [--only <part>,...]

It needs Docker, openssl, and Python 3.9. Everything it makes in Docker has a name that begins with
"gantry-e2e-", and is removed at the end. With --from, it first fills the older version with data, and then
upgrades it, goes back, and upgrades it again.

Exit code 0: everything was as expected. 1: something was not.
"""

from __future__ import annotations

import argparse
import base64
import json
import os
import re
import secrets
import smtplib
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from email.message import EmailMessage
from pathlib import Path

HERE = Path(__file__).resolve().parent
ACCEPTANCE = HERE.parent.parent / "scripts" / "acceptance-test.py"
# By digest, so that the same test runs next year.
CLAMAV = "clamav/clamav-debian:1.4@sha256:47eee43941815ccc7af8883964370ee23b94b815a8245d82d0b33dceb61bda96"
MAIL = "axllent/mailpit@sha256:1f1a10999bb1ff72519f4d2693b1e08d878dd90f3beeb6abb5ecf1889f960721"
HELPER = "python:3.12-slim@sha256:df5f432ededef71dda688441d1e57f631b2427541ac6cce5cf65da41745d3f76"
RUN = f"gantry-e2e-{os.getpid()}"
UID = "65532"
PRESET = "au-pspf-ism"
TFN = "Tax file number: 123 456 782"
PASSWORDS = {name: secrets.token_urlsafe(18) for name in ("admin", "sam", "kim", "ali", "root2")}

failures: list[str] = []


def docker(*args: str, stdin: bytes | None = None, check: bool = True) -> str:
    done = subprocess.run(["docker", *args], input=stdin, capture_output=True, check=False)
    if check and done.returncode != 0:
        raise RuntimeError(f"docker {' '.join(args)[:200]}: {done.stderr.decode(errors='replace')[-1500:]}")
    return (done.stdout + (b"" if check else done.stderr)).decode(errors="replace").strip()


def expect(what: str, is_so: object, more: object = "") -> bool:
    print(f"  {'ok  ' if is_so else 'FAIL'} {what}" + ("" if is_so else f"  ({str(more)[:600]})"), flush=True)
    if not is_so:
        failures.append(what)
    return bool(is_so)


def until(seconds: float, ask, every: float = 1.0):
    """What `ask` returns as soon as that is true, or its last answer."""
    end = time.time() + seconds
    while True:
        try:
            answer = ask()
        except (OSError, RuntimeError, ValueError) as error:
            answer = None
            print(f"       ({type(error).__name__})", flush=True) if time.time() > end else None
        if answer or time.time() > end:
            return answer
        time.sleep(every)


def free_port() -> int:
    with socket.socket() as one:
        one.bind(("127.0.0.1", 0))
        return one.getsockname()[1]


class Gantry:
    """One container, and those who use it."""

    def __init__(self, name: str, image: str, data: str, tls: Path, settings: dict[str, str], more: list[str] = ()):
        self.name, self.image, self.data, self.tls = f"{RUN}-{name}", image, data, tls
        self.web, self.smtp = free_port(), free_port()
        self.settings, self.more = settings, list(more)
        self.context = ssl.create_default_context(cafile=str(tls / "tls.crt"))
        self.sessions: dict[str, str] = {}

    def start(self, wait: float = 60) -> bool:
        docker("rm", "-f", self.name, check=False)
        options = [f"--env={key}={value}" for key, value in self.settings.items()]
        docker(
            "run", "-d", "--name", self.name, "--network", RUN, "--init", "--read-only", "--tmpfs", "/tmp",
            "--cap-drop", "ALL", "--security-opt", "no-new-privileges:true", "--memory", "6g", "--pids-limit", "512",
            "-p", f"127.0.0.1:{self.web}:8080", "-p", f"127.0.0.1:{self.smtp}:2525",
            "-v", f"{self.data}:/data", "-v", f"{RUN}-keys:/keys:ro", "-v", f"{RUN}-backups:/backups",
            *options, *self.more, self.image,
        )
        self.sessions.clear()
        return bool(until(wait, self.is_ready))

    def is_ready(self) -> bool:
        return self.ask("GET", "/readyz")[0] == 200

    def log(self) -> str:
        return docker("logs", self.name, check=False)

    def tool(self, *args: str, volume: str | None = None) -> tuple[int, str]:
        """Run the program once, with the data, as an administrator does while the server is stopped."""
        done = subprocess.run(
            ["docker", "run", "--rm", "-v", f"{volume or self.data}:/data", "-v", f"{RUN}-keys:/keys:ro",
             "-v", f"{RUN}-backups:/backups", *[f"--env={k}={v}" for k, v in self.settings.items()], self.image, *args],
            capture_output=True, check=False,
        )
        return done.returncode, (done.stdout + done.stderr).decode(errors="replace")

    def ask(self, method: str, path: str, body: object = None, who: str | None = None, kind: str = "application/json",
            headers: dict | None = None) -> tuple[int, bytes]:
        data = body if isinstance(body, bytes) else None if body is None else json.dumps(body).encode()
        request = urllib.request.Request(f"https://localhost:{self.web}{path}", data=data, method=method)
        request.add_header("Content-Type", kind)
        for key, value in (headers or {}).items():
            request.add_header(key, value)
        if who:
            request.add_header("Cookie", self.session(who))
        try:
            with urllib.request.urlopen(request, timeout=180, context=self.context) as reply:
                self.cookie = reply.headers.get("Set-Cookie", "")
                return reply.status, reply.read()
        except urllib.error.HTTPError as error:
            return error.code, error.read()
        except (urllib.error.URLError, ConnectionError, TimeoutError, ssl.SSLError) as error:
            return 0, str(error).encode()

    def session(self, who: str) -> str:
        if who not in self.sessions:
            status, said = self.ask("POST", "/api/v4/auth/login", {"user": who, "password": PASSWORDS[who]})
            if status != 200:
                raise RuntimeError(f"{who} cannot sign in: {status} {said[:200]!r}")
            self.sessions[who] = self.cookie.split(";")[0]
        return self.sessions[who]

    def api(self, method: str, path: str, body: object = None, who: str | None = "admin", **more) -> tuple[int, object]:
        status, said = self.ask(method, f"/api/v4/{path}", body, who, **more)
        try:
            reply = json.loads(said)
        except ValueError:
            return status, said
        return status, reply["api_response"] if status < 400 else reply.get("api_error_message")

    def transfer(self, name: str, content: bytes, who: str = "sam", **options: str) -> tuple[int, object]:
        query = urllib.parse.urlencode(
            {"filename": name, "policy": "external-exchange", "classification": "OFFICIAL", **options})
        return self.api("POST", f"transfer/submit?{query}", content, who, kind="application/octet-stream")

    def mail(self, subject: str, text: str = "Hello", files: dict[str, bytes] | None = None) -> str:
        """Send a mail, and return the answer of the gateway, such as "250"."""
        message = EmailMessage()
        message["From"], message["To"], message["Subject"] = "sender@partner.example", "lee@agency.example", subject
        message.set_content(text)
        message.add_alternative(f"<html><body><p>{text}</p></body></html>", subtype="html")
        for name, content in (files or {}).items():
            message.add_attachment(content, maintype="application", subtype="octet-stream", filename=name)
        try:
            with smtplib.SMTP("127.0.0.1", self.smtp, timeout=180) as gateway:
                gateway.send_message(message)
            return "250"
        except smtplib.SMTPResponseException as error:
            return f"{error.smtp_code} {error.smtp_error.decode(errors='replace')}"
        except smtplib.SMTPRecipientsRefused as error:
            code, why = next(iter(error.recipients.values()))
            return f"{code} {why.decode(errors='replace')}"
        except (OSError, smtplib.SMTPException) as error:
            return f"no answer: {error}"

    def audit(self) -> tuple[int, object]:
        return self.api("GET", "system/audit/verify")


class World:
    """The antivirus, the mail server, and the keys."""

    def __init__(self, work: Path):
        self.work, self.inbox = work, free_port()

    def build(self) -> None:
        docker("network", "create", RUN)
        for volume in ("keys", "backups", "data"):
            docker("volume", "create", f"{RUN}-{volume}")
        subprocess.run(
            ["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "2", "-subj", "/CN=localhost",
             "-addext", "subjectAltName=DNS:localhost", "-keyout", str(self.work / "tls.key"), "-out",
             str(self.work / "tls.crt")], check=True, capture_output=True)
        subprocess.run(["openssl", "genpkey", "-algorithm", "ed25519", "-out", str(self.work / "signing.pem")],
                       check=True, capture_output=True)
        (self.work / "master.key").write_text(secrets.token_hex(32))
        for name in ("tls.key", "tls.crt", "signing.pem", "master.key"):
            self.put("keys", name, (self.work / name).read_bytes())
        self.helper(f"chown {UID}:{UID} /v && chmod 700 /v", "backups")
        docker("run", "-d", "--name", f"{RUN}-clamav", "--network", RUN, "--network-alias", "clamav",
               "--env=CLAMAV_NO_FRESHCLAMD=true", CLAMAV)
        docker("run", "-d", "--name", f"{RUN}-mail", "--network", RUN, "--network-alias", "mail",
               "-p", f"127.0.0.1:{self.inbox}:8025", MAIL)

    def helper(self, script: str, volume: str, stdin: bytes | None = None) -> str:
        name = volume if volume.startswith(RUN) else f"{RUN}-{volume}"
        return docker("run", "--rm", "-i", "-v", f"{name}:/v", HELPER, "sh", "-c", script, stdin=stdin)

    def put(self, volume: str, name: str, content: bytes) -> None:
        self.helper(f"cat > /v/{name} && chown {UID}:{UID} /v/{name} && chmod 600 /v/{name}", volume, content)

    def wait_for_antivirus(self) -> bool:
        ping = "import socket;s=socket.create_connection(('clamav',3310),5);s.send(b'zPING\\0');print(s.recv(9))"
        return bool(until(240, lambda: "PONG" in docker("run", "--rm", "--network", RUN, HELPER, "python3", "-c", ping,
                                                        check=False), 3))

    def arrived(self, subject: str) -> list[dict]:
        with urllib.request.urlopen(f"http://127.0.0.1:{self.inbox}/api/v1/messages?limit=500", timeout=20) as reply:
            messages = json.load(reply)["messages"]
        return [it for it in messages if it["Subject"] == subject]

    def settings(self, **more: str) -> dict[str, str]:
        return {
            "GANTRY_ADMIN_PASSWORD": PASSWORDS["admin"],
            "GANTRY_CLASSIFICATION_PRESET": PRESET,
            "GANTRY_TLS_CERT": "/keys/tls.crt",
            "GANTRY_TLS_KEY": "/keys/tls.key",
            "GANTRY_ENCRYPT_AT_REST": "true",
            "GANTRY_MASTER_KEY_FILE": "/keys/master.key",
            "GANTRY_SIGNING_KEY_FILE": "/keys/signing.pem",
            "GANTRY_CLAMD_ADDR": "clamav:3310",
            "GANTRY_CLAMAV_FAIL_CLOSED": "true",
            "GANTRY_SMTP_BIND": "0.0.0.0:2525",
            "GANTRY_SMTP_UPSTREAM": "mail:1025",
            "GANTRY_SMTP_ALLOWED_DOMAINS": "agency.example",
            "GANTRY_SMTP_CONNECTIONS_EACH": "0",
            "GANTRY_LOG_FORMAT": "json",
            "GANTRY_API_RATE_LIMIT_RPM": "0",
            **more,
        }

    def remove(self) -> None:
        """Only what has the name of this run."""
        for kind, listing, remove in (("ps", ["-aq"], ["rm", "-f", "-v"]), ("volume", ["-q"], ["volume", "rm", "-f"]),
                                      ("network", ["-q"], ["network", "rm"])):
            words = ["ps", *listing] if kind == "ps" else [kind, "ls", *listing]
            found = docker(*words, "--filter", f"name={RUN}", check=False).split()
            if found:
                docker(*remove, *found, check=False)


def pdf(text: str, script: bool = False) -> bytes:
    stream = f"BT /F1 12 Tf 72 720 Td ({text}) Tj ET".encode()
    parts = [
        b"<< /Type /Catalog /Pages 2 0 R%s >>"
        % (b" /OpenAction << /S /JavaScript /JS (app.alert\\(1\\)) >>" if script else b""),
        b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
        b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Contents 4 0 R /Resources << /Font << /F1 5 0 R >> >> >>",
        b"<< /Length %d >>\nstream\n%s\nendstream" % (len(stream), stream),
        b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>",
    ]
    out, offsets = b"%PDF-1.4\n", []
    for number, part in enumerate(parts, 1):
        offsets.append(len(out))
        out += b"%d 0 obj\n%s\nendobj\n" % (number, part)
    table = b"".join(b"%010d 00000 n \n" % it for it in offsets)
    return out + b"xref\n0 6\n0000000000 65535 f \n%strailer\n<< /Size 6 /Root 1 0 R >>\nstartxref\n%d\n%%%%EOF\n" % (
        table, len(out))


def make_accounts(gantry: Gantry) -> None:
    for name, roles, is_admin in (
        ("sam", ["submission_create", "submission_view"], False),
        ("kim", ["submission_create", "submission_view", "approver"], False),
        ("ali", ["submission_view", "auditor"], False),
        ("root2", ["administration"], True),
    ):
        status, said = gantry.api("POST", f"user/{name}", {
            "name": name, "password": PASSWORDS[name], "roles": roles, "is_admin": is_admin,
            "classification": "TOP SECRET" if is_admin or name == "ali" else "PROTECTED", "create_only": True})
        expect(f"an administrator makes the account {name}", status == 200, said)


def fill(gantry: Gantry) -> dict:
    """Use a server in the usual ways, and remember what has to be there later."""
    make_accounts(gantry)
    kept: dict = {}
    status, sent = gantry.transfer("report.pdf", pdf("Quarterly report"))
    if expect("an ordinary file is cleaned and released", status == 200 and sent["released"], sent):
        kept["released"] = sent["transfer"]["id"]
        kept["content"] = gantry.ask("GET", f"/api/v4/transfer/quarantine/{kept['released']}/download", who="sam")[1]
        expect("it is a PDF", kept["content"].startswith(b"%PDF"), kept["content"][:200])
    status, held = gantry.transfer("tfn.txt", TFN.encode())
    if expect("a file with a tax file number is held", status == 200 and not held["released"], held):
        kept["held"] = held["transfer"]["id"]
    status, said = gantry.api("POST", "submit", {"content": "A note to look at", "name": "note.txt"}, "sam")
    if expect("a file is taken for analysis", status == 200, said):
        kept["submission"] = said.get("sid") or said.get("submission", {}).get("sid")
    expect("an ordinary mail is delivered", gantry.mail("before-1", files={"a.pdf": pdf("Minutes")}).startswith("250"))
    return kept


def check_kept(gantry: Gantry, kept: dict, when: str) -> None:
    expect(f"{when}: everybody can sign in", all(gantry.session(it) for it in ("sam", "kim", "ali", "root2")))
    got = gantry.ask("GET", f"/api/v4/transfer/quarantine/{kept['released']}/download", who="sam")
    expect(f"{when}: a released file is the same", got[1] == kept["content"], got[0])
    status, item = gantry.api("GET", f"transfer/quarantine/{kept['held']}", who="kim")
    expect(f"{when}: a held file still waits", status == 200 and item["status"] == "pending_review", item)
    if kept.get("submission"):
        status, said = gantry.api("GET", f"submission/{kept['submission']}", who="sam")
        expect(f"{when}: the analysis is there", status == 200, said)
    status, said = gantry.audit()
    expect(f"{when}: the audit log is whole", status == 200 and said.get("valid") is True, said)


def upgrade(world: World, older: str, newer: str) -> Gantry:
    print(f"== upgrade from {older}, and back")
    old = Gantry("server", older, f"{RUN}-data", world.work, world.settings())
    if not expect("the older version starts", old.start(), old.log()[-1500:]):
        raise RuntimeError("nothing to upgrade")
    kept = fill(old)
    # 0.1.0-rc.2 cannot make backups, so this is the way that every version has.
    docker("stop", old.name)
    docker("volume", "create", f"{RUN}-back")
    docker("run", "--rm", "-v", f"{old.data}:/from:ro", "-v", f"{RUN}-back:/to", HELPER, "cp", "-a", "/from/.", "/to/")
    new = Gantry("server", newer, f"{RUN}-data", world.work, world.settings())
    started = time.time()
    expect("the new version starts with the old data", new.start(120), new.log()[-1500:])
    print(f"       ready after {time.time() - started:.0f} s")
    check_kept(new, kept, "after the upgrade")
    docker("rm", "-f", new.name)

    back = Gantry("server", older, f"{RUN}-back", world.work, world.settings())
    expect("the older version runs again with the copy from before", back.start(), back.log()[-1500:])
    check_kept(back, kept, "after going back")
    docker("rm", "-f", back.name)

    new.start()
    status, said = new.api("POST", f"transfer/quarantine/{kept['held']}/review",
                           {"action": "approve", "justification": "Checked by phone", "urgent_override": True}, "root2")
    expect("a file that the older version held can be approved", status == 200, said)
    return new


def acceptance(gantry: Gantry, *more: str) -> tuple[int, str]:
    # An API key of somebody who may approve, as the guide asks for.
    name = f"acceptance-{secrets.token_hex(4)}"
    status, key = gantry.api("POST", "auth/apikey", {"name": name, "acl": ["R", "W"]}, "kim")
    if status != 200:
        return 1, str(key)
    done = subprocess.run([sys.executable, str(ACCEPTANCE), *more], capture_output=True, check=False,
                          env={**os.environ, "GANTRY_API_KEY": key["apikey"]})
    return done.returncode, (done.stdout + done.stderr).decode(errors="replace")


def samples(gantry: Gantry, world: World) -> None:
    print("== the samples of the acceptance test")
    web = ["--url", f"https://localhost:{gantry.web}", "--ca-file", str(world.work / "tls.crt")]
    code, said = acceptance(gantry, *web)
    expect("as transfers", code == 0, said[-1500:])
    code, said = acceptance(gantry, *web, "--protected-marking", "OFFICIAL")
    expect("the test itself notices a rule that lets too much through", code == 1, said[-600:])
    status, sent = gantry.transfer("script.pdf", pdf("With a script", script=True))
    item = sent["transfer"] if status == 200 else {}
    expect("a PDF that runs a script is held", item and not sent["released"], sent)
    status, _ = gantry.api("POST", f"transfer/quarantine/{item['id']}/review",
                           {"action": "approve", "justification": "Checked by phone"}, "kim")
    expect("a reviewer cannot let it go", status == 403, status)
    code, said = acceptance(gantry, "--smtp", f"127.0.0.1:{gantry.smtp}", "--mail-from", "tester@partner.example",
                            "--mail-to", "test@agency.example")
    expect("as mails", code == 0, said[-1500:])


def roles(gantry: Gantry) -> None:
    print("== who may do what")
    status, _ = gantry.ask("GET", "/api/v4/transfer/quarantine")
    expect("nobody sees transfers without signing in", status == 401, status)
    status, _ = gantry.ask("POST", "/api/v4/auth/login", {"user": "admin", "password": "gantry-admin"})
    expect("a wrong password is refused", status == 401, status)
    status, held = gantry.transfer("own.txt", f"{TFN} own".encode(), "kim")
    own = held["transfer"]["id"]
    review = {"action": "approve", "justification": "Checked by phone"}
    status, said = gantry.api("POST", f"transfer/quarantine/{own}/review", review, "kim")
    expect("nobody approves what they sent", status == 403, (status, said))
    status, said = gantry.api("POST", f"transfer/quarantine/{own}/review", review, "sam")
    expect("a sender cannot approve", status in (403, 404), (status, said))
    status, said = gantry.api("POST", f"transfer/quarantine/{own}/review", review, "ali")
    expect("an auditor cannot approve", status in (403, 404), (status, said))
    for who in ("sam", "kim", "ali"):
        status, _ = gantry.api("GET", "user/list", who=who)
        expect(f"{who} cannot list the accounts", status == 403, status)
        status, _ = gantry.api("POST", "user/mallory", {"password": secrets.token_urlsafe(18), "is_admin": True}, who)
        expect(f"{who} cannot make an account", status == 403, status)
    status, _ = gantry.api("GET", "system/audit?limit=1", who="ali")
    expect("the auditor reads the audit log", status == 200, status)
    status, _ = gantry.api("GET", "system/audit?limit=1", who="sam")
    expect("a sender does not", status == 403, status)
    status, said = gantry.api("POST", f"transfer/quarantine/{own}/review", {**review, "action": "reject"}, "root2")
    expect("somebody else rejects it", status == 200, said)
    status, _ = gantry.api("GET", f"transfer/quarantine/{own}/download", who="kim")
    expect("a rejected file cannot be downloaded", status in (403, 404, 409), status)
    status, said = gantry.api("POST", "auth/logout", {}, "sam")
    status, _ = gantry.api("GET", "user/whoami", who="sam")
    expect("a session ends when somebody signs out", status == 401, status)
    gantry.sessions.pop("sam")


def id_in(answer: str) -> str:
    found = re.search(r"tx-[0-9a-f]+", answer)
    return found[0] if found else ""


def approve(gantry: Gantry, transfer: str) -> tuple[int, object]:
    return gantry.api("POST", f"transfer/quarantine/{transfer}/review",
                      {"action": "approve", "justification": "Checked by phone", "urgent_override": True}, "root2")


def delivery(gantry: Gantry, transfer: str) -> str:
    _, item = gantry.api("GET", f"transfer/quarantine/{transfer}")
    return ((item.get("mail") or {}).get("delivery") or {}).get("state", "") if isinstance(item, dict) else ""


def mails(gantry: Gantry, world: World) -> None:
    print("== mail that is held, approved, and delivered")
    answer = gantry.mail("held-1", TFN)
    expect("a mail with a tax file number is held", answer.startswith("550") and id_in(answer), answer)
    expect("the recipient does not get it", not world.arrived("held-1"))
    status, said = approve(gantry, id_in(answer))
    expect("an administrator approves it", status == 200, said)
    expect("it is delivered, once", until(60, lambda: len(world.arrived("held-1")) == 1))
    answer = gantry.mail("held-2", TFN)
    gantry.api("POST", f"transfer/quarantine/{id_in(answer)}/review",
               {"action": "reject", "justification": "Not wanted"}, "root2")
    expect("a mail to another domain is not taken", "relay" in refused_recipient(gantry).lower()
           or refused_recipient(gantry).startswith("55"))
    time.sleep(3)
    expect("a rejected mail goes to nobody", not world.arrived("held-2"))


def refused_recipient(gantry: Gantry) -> str:
    try:
        with smtplib.SMTP("127.0.0.1", gantry.smtp, timeout=30) as gateway:
            gateway.sendmail("a@partner.example", ["b@elsewhere.example"], "Subject: x\r\n\r\nx")
        return "250"
    except smtplib.SMTPRecipientsRefused as error:
        code, why = next(iter(error.recipients.values()))
        return f"{code} {why.decode(errors='replace')}"


def outages(gantry: Gantry, world: World) -> None:
    print("== the mail server is away")
    held = id_in(gantry.mail("held-3", TFN))
    docker("stop", "-t", "1", f"{RUN}-mail")
    answer = gantry.mail("away-1")
    expect("the sender is told to try again", answer.startswith("451"), answer)
    approve(gantry, held)
    expect("an approved mail waits", until(90, lambda: delivery(gantry, held) == "waiting"), delivery(gantry, held))
    docker("start", f"{RUN}-mail")
    expect("a new mail gets through when it is back", until(60, lambda: gantry.mail("away-2").startswith("250"), 3))
    expect("the approved mail is delivered by itself", until(300, lambda: world.arrived("held-3"), 5),
           delivery(gantry, held))
    expect("and only once", len(world.arrived("held-3")) == 1 and delivery(gantry, held) == "delivered",
           delivery(gantry, held))

    print("== the antivirus is away")
    docker("stop", "-t", "1", f"{RUN}-clamav")
    web = ["--url", f"https://localhost:{gantry.web}", "--ca-file", str(world.work / "tls.crt")]
    code, said = acceptance(gantry, *web, "--scanner-is-down")
    expect("no file gets out", code == 0, said[-1500:])
    answer = gantry.mail("unscanned")
    expect("the sender of a mail is told to try again", answer.startswith("451"), answer)
    expect("Gantry itself stays ready", gantry.is_ready())
    docker("start", f"{RUN}-clamav")
    expect("the antivirus is back", world.wait_for_antivirus())
    expect("mail gets through again", until(120, lambda: gantry.mail("scanned").startswith("250"), 5))
    status, sent = gantry.transfer("after.pdf", pdf("After the outage"))
    expect("files get through again", status == 200 and sent["released"], sent)


def crash(gantry: Gantry) -> None:
    print("== the program is killed while files arrive")
    answers: list[tuple[int, object]] = []

    def send(number: int) -> None:
        for turn in range(6):
            answers.append(gantry.transfer(f"load-{number}-{turn}.pdf", pdf(f"Load {number} {turn}")))

    gantry.session("sam")
    threads = [threading.Thread(target=send, args=(it,)) for it in range(6)]
    for thread in threads:
        thread.start()
    time.sleep(4)
    docker("kill", gantry.name)
    for thread in threads:
        thread.join()
    confirmed = [it["transfer"]["id"] for status, it in answers if status == 200]
    docker("start", gantry.name)
    expect("it starts again", until(60, gantry.is_ready), gantry.log()[-1000:])
    lost = [it for it in confirmed if gantry.api("GET", f"transfer/quarantine/{it}/download", who="sam")[0] != 200]
    expect(f"all {len(confirmed)} files that it had confirmed are there", confirmed and not lost, lost)
    status, said = gantry.audit()
    expect("the audit log is whole", status == 200 and said.get("valid") is True, said)


def backup(gantry: Gantry, world: World) -> None:
    print("== backup and restore")
    status, sent = gantry.transfer("kept.pdf", pdf("Kept in the backup"))
    transfer = sent["transfer"]["id"]
    content = gantry.ask("GET", f"/api/v4/transfer/quarantine/{transfer}/download", who="sam")[1]
    docker("exec", gantry.name, "/usr/local/bin/gantry", "--data-dir", "/data", "--backup", "/backups/now")
    name = world.helper("ls /v/now", "backups").split()[0]
    code, said = gantry.tool("--verify-backup", f"/backups/now/{name}")
    expect("the backup can be checked", code == 0, said[-600:])
    found = world.helper("grep -rlE 'BEGIN PRIVATE KEY' /v/now | head; find /v/now -name '*.key' -o -name '*.pem'", "backups")
    expect("no key is in it", not found, found)
    docker("rm", "-f", gantry.name)
    docker("volume", "create", f"{RUN}-restored")
    world.helper(f"chown {UID}:{UID} /v", "restored")
    started = time.time()
    code, said = gantry.tool("--data-dir", "/data", "--restore", f"/backups/now/{name}", volume=f"{RUN}-restored")
    expect("it is restored into an empty volume", code == 0, said[-600:])
    again = Gantry("server", gantry.image, f"{RUN}-restored", world.work, gantry.settings)
    expect("Gantry starts with it", again.start(), again.log()[-1500:])
    print(f"       in use again after {time.time() - started:.0f} s")
    got = again.ask("GET", f"/api/v4/transfer/quarantine/{transfer}/download", who="sam")
    expect("a file from before is the same", got[1] == content, got[0])
    status, said = again.audit()
    expect("the audit log is whole", status == 200 and said.get("valid") is True, said)

    world.put("keys", "other.key", secrets.token_hex(32).encode())
    wrong = Gantry("wrong", gantry.image, f"{RUN}-restored", world.work,
                   {**gantry.settings, "GANTRY_MASTER_KEY_FILE": "/keys/other.key"})
    docker("rm", "-f", again.name)
    expect("it does not start with another master key", not wrong.start(8), "it is ready")
    expect("and says why", "master key" in wrong.log().lower(), wrong.log()[-600:])
    docker("rm", "-f", wrong.name)
    code, said = gantry.tool("--data-dir", "/data", "--restore", f"/backups/now/{name}", volume=f"{RUN}-restored")
    expect("a restore does not overwrite data", code != 0, said[-300:])


def full_disk(image: str, world: World) -> None:
    print("== the disk is full")
    volume = f"{RUN}-small"
    docker("volume", "create", "--opt", "type=tmpfs", "--opt", "device=tmpfs", "--opt", f"o=size=200m,uid={UID},gid={UID}", volume)
    # It exists as long as somebody uses it.
    docker("run", "-d", "--name", f"{RUN}-holder", "-v", f"{volume}:/v", HELPER, "sleep", "3600")
    gantry = Gantry("small", image, volume, world.work, world.settings())
    if not expect("Gantry starts on a small disk", gantry.start(), gantry.log()[-1500:]):
        return
    make_accounts(gantry)
    status, sent = gantry.transfer("first.pdf", pdf("Before"))
    first = sent["transfer"]["id"]
    for who in ("sam", "kim", "root2"):
        gantry.session(who)
    held = id_in(gantry.mail("full-0", TFN))
    # Something else on the same disk leaves 40 MiB.
    docker("exec", f"{RUN}-holder", "sh", "-c",
           "head -c $(( ($(df -k /v | awk 'END{print $4}') - 40960) * 1024 )) /dev/zero > /v/fill")
    status, sent = gantry.transfer("second.pdf", pdf("While it is full " + "x" * 3000))
    expect("no file is released", status >= 500 or (status == 200 and not sent["released"]), (status, sent))
    status, said = gantry.api("POST", "submit", {"content": "While it is full", "name": "full.txt"}, "sam")
    expect("no file is taken for analysis", status == 503 and "room" in str(said), (status, said))
    answer = gantry.mail("full-1", TFN)
    expect("the sender of a mail that would be held is told to try again", answer.startswith("451"), answer)
    expect("it is not delivered", not world.arrived("full-1"))
    # Nothing of it has to be stored.
    answer = gantry.mail("full-2", files={"a.pdf": pdf("While it is full")})
    expect("an ordinary mail still gets through", answer.startswith("250") and world.arrived("full-2"), answer)
    # Another answer than 200 would make Kubernetes start it again and again.
    code, said = gantry.ask("GET", "/readyz")
    expect("/readyz says so, and that it runs", code == 200 and json.loads(said).get("disk") == "full", (code, said))
    gantry.sessions.clear()
    expect("people can still sign in", gantry.session("root2"))
    status, said = gantry.api("GET", "system/status")
    expect("an administrator sees why", status == 200 and (said.get("disk") or {}).get("is_full"), (status, str(said)[:300]))
    expect("the audit log is still written", said.get("audit_write_failures") == 0, said.get("audit_write_failures"))
    print("== there is room again")
    docker("exec", f"{RUN}-holder", "rm", "/v/fill")
    expect("it is ready again by itself", until(90, gantry.is_ready))
    status, sent = gantry.transfer("third.pdf", pdf("Afterwards"))
    expect("files get through again", status == 200 and sent["released"], (status, sent))
    expect("mail gets through again", until(30, lambda: gantry.mail("full-3").startswith("250"), 3))
    got = gantry.api("GET", f"transfer/quarantine/{first}/download", who="sam")
    expect("a file from before is still there", got[0] == 200, got)
    approve(gantry, held)
    expect("a mail from before can be approved", until(60, lambda: world.arrived("full-0")), delivery(gantry, held))
    status, said = gantry.audit()
    expect("the audit log is whole", status == 200 and said.get("valid") is True, said)
    docker("rm", "-f", gantry.name, f"{RUN}-holder")


def monitoring(gantry: Gantry) -> None:
    print("== monitoring and logs")
    status, said = gantry.ask("GET", "/metrics", who="admin")
    text = said.decode(errors="replace")
    for name in ("gantry_uptime_seconds", "gantry_audit_write_failures_total", "gantry_smtp_messages_total",
                 "gantry_disk_free_bytes"):
        expect(f"there is the metric {name}", f"\n{name}" in text, status)
    expect("only administrators read them", gantry.ask("GET", "/metrics")[0] == 401)
    code = docker("exec", gantry.name, "/usr/local/bin/gantry", "--sandbox-selftest", check=False)
    expect("the sandbox works", '"seccomp_supported":true' in code, code)
    log = gantry.log()
    expect("every line of the log is JSON", all(it.startswith("{") for it in log.splitlines() if it), log[:300])
    words = [*PASSWORDS.values(), *(it.split("=", 1)[-1] for it in gantry.sessions.values())]
    words.append((Path(gantry.tls) / "master.key").read_text())
    expect("no password, session, or key is in the log", not any(it in log for it in words))
    errors = [it for it in log.splitlines() if '"level":"ERROR"' in it]
    expect("no errors are in the log", not errors, errors[:3])


def main() -> int:
    options = argparse.ArgumentParser(description=(__doc__ or "").split("\n")[1])
    options.add_argument("image")
    options.add_argument("--from", dest="older", help="an older image to upgrade from")
    options.add_argument("--only", default="samples,roles,mails,outages,crash,monitoring,backup,full_disk")
    options = options.parse_args()
    parts = options.only.split(",")
    started = time.time()
    with tempfile.TemporaryDirectory() as folder:
        world = World(Path(folder))
        try:
            world.build()
            expect("the antivirus runs", world.wait_for_antivirus())
            if options.older:
                gantry = upgrade(world, options.older, options.image)
            else:
                gantry = Gantry("server", options.image, f"{RUN}-data", world.work, world.settings())
                expect("Gantry starts", gantry.start(), gantry.log()[-1500:])
                fill(gantry)
            for part, test in (("samples", samples), ("roles", lambda g, _: roles(g)), ("mails", mails),
                               ("monitoring", lambda g, _: monitoring(g)), ("outages", outages),
                               ("crash", lambda g, _: crash(g)), ("backup", backup),
                               ("full_disk", lambda g, w: full_disk(g.image, w))):
                if part in parts:
                    test(gantry, world)
        finally:
            world.remove()
    print(f"{'Everything was as expected' if not failures else f'{len(failures)} things were not as expected'}, after {time.time() - started:.0f} s")
    for one in failures:
        print(f"  - {one}")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
