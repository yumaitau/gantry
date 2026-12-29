#!/usr/bin/env python3
"""Draws the diagrams of the client pack and the deployment guide.

    python3 docs/client/tools/diagrams.py        # writes images/*.svg, and *.png if rsvg-convert is there

Everything is in pixels. Text is not wrapped: the script fails, and says which lines do not fit.
"""

import html
import shutil
import subprocess
import sys
from pathlib import Path

INK, MUTED, LINE, PANEL, FLOW, STOP, GOOD = "#1b2530", "#55616e", "#7b8794", "#f4f6fa", "#2f4d6b", "#9b2c2c", "#2c6e49"
IMAGES = Path(__file__).resolve().parent.parent / "images"
# How wide a letter is on average, as a part of the size of the font. Measured with Helvetica.
WIDTH, WIDTH_BOLD = 0.485, 0.55
TOO_LONG = []


class Drawing:
    def __init__(self, name, width, height, title, subtitle):
        self.name, self.width, self.height, self.title = name, width, height, title
        self.parts = []
        self.text(24, 36, title, 22, bold=True)
        self.text(24, 62, subtitle, 14, MUTED)

    def text(self, x, y, line, size=13, color=INK, bold=False, middle=False, room=None):
        needs = len(line) * size * (WIDTH_BOLD if bold else WIDTH)
        if needs > (room or self.width - x):
            TOO_LONG.append(f"{self.name}: does not fit ({needs:.0f} of {room or self.width - x:.0f}): {line}")
        weight, anchor = ' font-weight="600"' if bold else "", ' text-anchor="middle"' if middle else ""
        self.parts.append(f'<text x="{x}" y="{y}" font-size="{size}" fill="{color}"{weight}{anchor}>{html.escape(line)}</text>')

    def _frame(self, x, y, w, h, fill, line, width, dashed=False):
        dash = ' stroke-dasharray="7 5"' if dashed else ""
        self.parts.append(f'<rect x="{x}" y="{y}" width="{w}" height="{h}" rx="7" fill="{fill}" stroke="{line}" stroke-width="{width}"{dash}/>')

    def panel(self, x, y, w, h, title, subtitle="", dashed=False, line=LINE):
        self._frame(x, y, w, h, PANEL, line, 1.6, dashed)
        self.text(x + 14, y + 25, title, 15, bold=True, room=w - 20)
        if subtitle:
            self.text(x + 14, y + 44, subtitle, 12, MUTED, room=w - 20)

    def box(self, x, y, w, h, title, *lines, line=LINE, fill="#ffffff"):
        if 26 + 17 * len(lines) + 4 > h:
            TOO_LONG.append(f"{self.name}: too many lines in {title}")
        self._frame(x, y, w, h, fill, line, 1.2)
        self.text(x + 12, y + 22, title, 14, bold=True, room=w - 18)
        for n, text in enumerate(lines):
            self.text(x + 12, y + 41 + 17 * n, text, 12, MUTED, room=w - 18)

    def arrow(self, *points, label="", at=None, dashed=False, color=FLOW, both=False):
        path = " ".join(f"{x},{y}" for x, y in points)
        dash = ' stroke-dasharray="6 4"' if dashed else ""
        start = f' marker-start="url(#{color[1:]}s)"' if both else ""
        self.parts.append(f'<polyline points="{path}" fill="none" stroke="{color}" stroke-width="1.8"{dash}{start} marker-end="url(#{color[1:]}e)"/>')
        if label:
            self.text(at[0], at[1], label, 12, MUTED)

    def badge(self, x, y, label, color=STOP):
        r = 15
        self.parts.append(f'<circle cx="{x}" cy="{y}" r="{r}" fill="{color}"/>')
        self.text(x, y + 4, label, 11, "#ffffff", bold=True, middle=True, room=40)

    def notes(self, y, *lines):
        for n, line in enumerate(lines):
            self.text(24, y + 21 * n, line, 13)

    def save(self):
        markers = "".join(
            f'<marker id="{c[1:]}{end}" viewBox="0 0 10 10" refX="{ref}" refY="5" markerWidth="7" markerHeight="7" orient="auto"><path d="{shape}" fill="{c}"/></marker>'
            for c in (FLOW, STOP, GOOD)
            for end, ref, shape in (("e", 9, "M0 0L10 5L0 10z"), ("s", 1, "M10 0L0 5L10 10z"))
        )
        svg = (
            f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {self.width} {self.height}" role="img" aria-label="{html.escape(self.title)}" '
            f'font-family="Helvetica, Arial, sans-serif"><defs>{markers}</defs><rect width="100%" height="100%" fill="#ffffff"/>'
            + "\n".join(self.parts) + "</svg>\n"
        )
        IMAGES.mkdir(exist_ok=True)
        path = IMAGES / f"{self.name}.svg"
        path.write_text(svg, encoding="utf-8")
        if shutil.which("rsvg-convert"):
            subprocess.run(["rsvg-convert", "-w", str(self.width * 2), str(path), "-o", str(path.with_suffix(".png"))], check=True)


def logical():
    d = Drawing("01-logical-architecture", 1180, 760, "Gantry logical architecture", "One program on one server. Files are read in processes of their own, which have no rights.")
    d.panel(24, 90, 230, 520, "Where files come from")
    for n, (title, *lines) in enumerate([
        ("People", "Console in the browser"), ("Partners", "Upload links"), ("Programs", "REST API, MCP"), ("Mail servers", "SMTP"),
        ("Web proxies", "ICAP"), ("Other systems", "Folders, SFTP, SMB, diode"), ("USB drives", "In the browser"),
    ]):
        d.box(40, 126 + 68 * n, 198, 56, title, *lines)
    d.panel(300, 90, 560, 520, "Gantry server", "One process, one account without rights on the machine")
    d.box(318, 150, 250, 92, "Ways in", "Sign-in, roles, clearance,", "limits for size and rate,", "each protocol checked strictly")
    d.box(592, 150, 250, 92, "Rules that decide", "Direction, markings, approvals,", "names of files. Eight of them", "are proved mathematically", line=GOOD)
    d.box(318, 270, 250, 74, "Malware scan", "YARA rules, lists of known files,", "your antivirus engines")
    d.box(592, 270, 250, 74, "Review", "Held files, content as it would", "leave, up to ten approvers")
    d.panel(318, 368, 524, 124, "Processes that read files", "No files, no network, no keys of the server. The kernel enforces it.", dashed=True, line=STOP)
    d.box(332, 424, 156, 56, "Cleaning", "Writes a new file")
    d.box(502, 424, 156, 56, "Analysis", "Unpacks and looks")
    d.box(672, 424, 156, 56, "Content check", "Markings, words, DLP")
    d.box(318, 516, 250, 76, "Database and files", "SQLite and files by hash,", "encrypted if you turn it on")
    d.box(592, 516, 250, 76, "Audit log", "Each entry has the hash", "of the one before")
    d.panel(906, 90, 250, 250, "Where files go")
    d.box(922, 126, 218, 56, "People and partners", "Download, share")
    d.box(922, 194, 218, 56, "Mail and proxy servers", "Mail and pages go on")
    d.box(922, 262, 218, 56, "Other systems", "Folders, SFTP, SMB, diode")
    d.panel(906, 362, 250, 248, "What you can connect")
    d.box(922, 398, 218, 56, "Identity provider", "OpenID Connect")
    d.box(922, 466, 218, 56, "Antivirus", "ClamAV, ICAP, Defender")
    d.box(922, 534, 218, 56, "SIEM and monitoring", "Syslog, Sentinel, Elastic")
    d.arrow((254, 196), (318, 196))
    d.arrow((568, 196), (592, 196))
    d.arrow((443, 242), (443, 270))
    d.arrow((443, 344), (443, 368))
    d.arrow((717, 368), (717, 344))
    d.arrow((842, 196), (906, 196))
    d.arrow((842, 555), (906, 555), dashed=True)
    d.arrow((568, 325), (580, 325), (580, 256), (874, 256), (874, 494), (906, 494), dashed=True)
    d.notes(645, "Nothing outside of the server is needed to run it. Dashed lines are optional or carry no files.",
            "The files themselves leave only by the lines at the top right, and only after the rules have decided.",
            "Lookups on the internet, such as VirusTotal, are off unless you give a key, and never get marked files.",
            "Everything on this page is one installation. Two networks need two of them: see the deployment guide.")
    d.save()


def life():
    d = Drawing("02-life-of-a-file", 1180, 520, "The life of a file", "Each step can hold or refuse it. No step can be skipped by whoever sends the file.")
    steps = [
        ("1 Take in", "Limits of size,", "rate, and time"), ("2 What is it?", "By its content,", "not its name"), ("3 Open", "Passwords, archives", "in archives"),
        ("4 Scan", "Antivirus, YARA,", "known files"), ("5 Clean", "Written again", "from known parts"), ("6 Read", "Markings, words,", "sensitive data"), ("7 Decide", "Policy of", "the transfer"),
    ]
    for n, (title, *lines) in enumerate(steps):
        x = 24 + 163 * n
        d.box(x, 100, 146, 78, title, *lines, line=STOP if n in (2, 4, 5) else GOOD if n == 6 else LINE)
        if n:
            d.arrow((x - 17, 139), (x, 139))
    d.box(24, 270, 300, 96, "Refused", "Known malware, broken checks of a", "policy that blocks. Kept as evidence,", "never delivered.", line=STOP)
    d.box(440, 270, 300, 96, "Held for people", "They see the content as it would leave.", "Nobody approves what they sent.", "One to ten approvals.")
    d.box(856, 270, 300, 96, "Released", "The cleaned copy, with a signed", "receipt: hashes, who approved,", "what was taken out.", line=GOOD)
    d.arrow((1075, 178), (1075, 270), color=GOOD)
    d.arrow((1050, 178), (1050, 224), (590, 224), (590, 270))
    d.arrow((590, 224), (174, 224), (174, 270), color=STOP)
    d.arrow((740, 318), (856, 318), color=GOOD, label="approved", at=(770, 308))
    d.arrow((440, 318), (324, 318), color=STOP, label="rejected", at=(355, 308))
    d.notes(405, "Red frames: these steps read the file in a locked process. If it is stopped, runs out of time, or gives no answer, the file is held.",
            "If an antivirus engine that you connected does not answer, the file is held too, or the sender is asked to try again.",
            "Afterwards: if the file is found to be malicious later, Look back says who got it. Every month, an auditor goes through the log.")
    d.save()


def trust():
    d = Drawing("03-trust-boundaries", 1180, 640, "Trust boundaries", "Where data passes from something less trusted to something more trusted. The threat model goes through each.")
    d.panel(24, 90, 250, 420, "Not trusted", "Internet, partners, other networks", dashed=True, line=STOP)
    d.box(40, 154, 218, 74, "Files", "Every byte can be made", "by an attacker")
    d.box(40, 244, 218, 74, "Senders", "Mail servers, proxies,", "partners with a link")
    d.box(40, 334, 218, 74, "People with an account", "Up to their clearance", "and role")
    d.box(40, 424, 218, 56, "Answers of servers", "SFTP, SMB, identity")
    d.panel(340, 90, 480, 420, "Gantry server")
    d.box(358, 126, 444, 74, "Protocols", "HTTP, SMTP, ICAP, diode bundles. Bounded, strict,", "with sign-in or a list of who may connect")
    d.panel(358, 222, 444, 104, "Locked processes", "They see the file. The server does not trust what they say.", dashed=True, line=STOP)
    d.box(372, 276, 130, 40, "Cleaning")
    d.box(515, 276, 130, 40, "Analysis")
    d.box(658, 276, 130, 40, "Checks")
    d.box(358, 350, 214, 74, "Decisions", "Policies, approvals,", "separation of duties", line=GOOD)
    d.box(588, 350, 214, 74, "Data and keys", "Files, database, audit log,", "master and signing key")
    d.box(358, 440, 444, 52, "Administration", "Second factor, and a second administrator if you turn it on")
    d.panel(886, 90, 270, 420, "Your trusted network")
    d.box(902, 126, 238, 74, "Destinations", "Mailboxes, folders,", "the higher network")
    d.box(902, 226, 238, 74, "Security services", "Antivirus, SIEM,", "identity provider")
    d.box(902, 326, 238, 74, "Host and platform", "Operating system, containers,", "disks, backups")
    d.box(902, 426, 238, 56, "Administrators", "With access to the host")
    d.arrow((274, 163), (358, 163))
    d.arrow((802, 163), (902, 163), color=GOOD)
    d.arrow((802, 263), (902, 263), dashed=True, both=True)
    d.arrow((902, 400), (802, 400))
    d.arrow((274, 371), (316, 371), (316, 466), (358, 466), dashed=True)
    for (x, y, n) in [(307, 163, 1), (316, 418, 2), (580, 212, 3), (580, 338, 4), (853, 163, 5), (853, 263, 6), (853, 400, 7)]:
        d.badge(x, y, f"TB{n}")
    d.notes(545, "TB1 files and senders to the protocols. TB2 people with an account to what they may see and do. TB3 the server to the processes that read files.",
            "TB4 the answers of these processes to the decisions. TB5 released files to their destinations. TB6 the server to connected services.",
            "TB7 the host, its administrators, and the pipeline that builds Gantry, to the server and its keys.")
    d.save()


def dmz():
    d = Drawing("04-deployment-dmz", 1180, 610, "One server in a DMZ", "Files from the internet reach the internal network only through Gantry.")
    d.panel(24, 90, 230, 340, "Internet", dashed=True, line=STOP)
    d.box(40, 130, 198, 56, "Partners", "Browser")
    d.box(40, 210, 198, 56, "Mail servers", "SMTP")
    d.box(40, 290, 198, 56, "Web servers", "Pages and downloads")
    d.panel(310, 90, 500, 340, "DMZ")
    d.box(328, 130, 170, 56, "Reverse proxy", "TLS, 443")
    d.box(328, 210, 170, 56, "Spam filter", "25")
    d.box(328, 290, 170, 56, "Web proxy", "Squid or other")
    d.box(570, 170, 222, 140, "Gantry", "A machine of its own", "Console and API 8080", "Mail 2525, ICAP 1344", "Data on an encrypted disk,", "keys somewhere else", line=GOOD)
    d.box(570, 340, 222, 74, "Antivirus", "ClamAV 3310, a second", "engine over ICAP")
    d.panel(866, 90, 290, 340, "Internal network")
    d.box(882, 130, 258, 56, "Mail system", "Gets cleaned mail")
    d.box(882, 200, 258, 56, "Staff and reviewers", "Browser, over the proxy")
    d.box(882, 270, 258, 56, "Identity provider", "OpenID Connect")
    d.box(882, 340, 258, 74, "SIEM and backups", "Copy of the audit log,", "backups off the machine")
    for y in (158, 238, 318):
        d.arrow((238, y), (328, y))
    d.arrow((498, 158), (534, 158), (534, 200), (570, 200))
    d.arrow((498, 238), (570, 238))
    d.arrow((498, 318), (534, 318), (534, 280), (570, 280), both=True)
    d.arrow((681, 310), (681, 340))
    d.arrow((792, 190), (836, 190), (836, 158), (882, 158), color=GOOD)
    d.arrow((882, 228), (792, 228))
    d.arrow((792, 260), (836, 260), (836, 298), (882, 298), dashed=True)
    d.arrow((792, 290), (816, 290), (816, 377), (882, 377), dashed=True)
    d.notes(465, "Firewall: allow only the lines drawn here, by address and port. Block everything else that Gantry could open: it needs no internet.",
            "Nothing in the DMZ may open a connection to the internal network except those lines. Partners never reach the console's sign-in",
            "if the proxy lets only the paths of share links through from outside.",
            "Green lines carry released files. Dashed lines carry no files. The spam filter stays: Gantry does not judge senders.")
    d.save()


def diode():
    d = Drawing("05-deployment-two-networks", 1180, 560, "Two networks with a diode", "Two independent installations. The higher one trusts only the signature of the lower one, and checks again.")
    d.panel(24, 90, 420, 310, "Lower network", "For example OFFICIAL")
    d.box(40, 150, 180, 74, "Sources", "People, mail, partners,", "SFTP, drives")
    d.box(248, 150, 180, 110, "Gantry, lower side", "First full check", "Cleans, holds, approves", "Signs each bundle and", "gives it a number", line=GOOD)
    d.box(40, 300, 180, 74, "Own accounts", "Own keys, own log,", "own database")
    d.box(248, 300, 180, 74, "Sender of the diode", "Gets bundles in a folder", "that you connect")
    d.panel(494, 170, 192, 150, "Diode", "Certified hardware", line=STOP)
    d.box(510, 232, 160, 70, "One way", "Light, no return", "path at all", line=STOP)
    d.panel(736, 90, 420, 310, "Higher network", "For example PROTECTED")
    d.box(752, 300, 180, 74, "Receiver of the diode", "Puts bundles into", "a folder")
    d.box(752, 150, 180, 110, "Gantry, higher side", "Checks the signature", "Notes missing numbers", "Second full check", "with rules of its own", line=GOOD)
    d.box(960, 150, 180, 74, "Destinations", "People, folders,", "document systems")
    d.box(960, 300, 180, 74, "Own accounts", "Own keys, own log,", "own database")
    d.arrow((220, 187), (248, 187))
    d.arrow((338, 260), (338, 300))
    d.arrow((428, 337), (466, 337), (466, 267), (510, 267), color=STOP)
    d.arrow((670, 267), (710, 267), (710, 337), (752, 337), color=STOP)
    d.arrow((842, 300), (842, 260))
    d.arrow((932, 187), (960, 187), color=GOOD)
    d.notes(435, "The diode is not part of Gantry. For classified networks, use one that was evaluated. Gantry's rules do not replace it.",
            "The public key of the lower side is carried over once, by a person. A bundle that is changed, repeated, or out of order is noticed.",
            "Writing the bundle to the sender and reading it at the receiver takes a small script, which the diode guide describes.",
            "A mistake in Gantry is on both sides. For the most sensitive networks, put a filter of another maker on one of them.")
    d.save()


def kubernetes():
    d = Drawing("06-deployment-kubernetes", 1180, 560, "On Kubernetes", "One pod with a disk of its own, installed with the Helm chart.")
    d.panel(24, 90, 200, 310, "Outside")
    d.box(40, 130, 168, 56, "People", "HTTPS")
    d.box(40, 216, 168, 56, "Web proxies", "ICAP")
    d.box(40, 302, 168, 56, "Mail servers", "SMTP")
    d.panel(270, 90, 640, 310, "Namespace gantry", "Pod security: restricted. Network policy: nothing in or out that is not listed.")
    d.box(288, 154, 160, 56, "Ingress", "TLS")
    d.box(288, 230, 160, 56, "Service for ICAP", "If you turn it on")
    d.box(288, 306, 160, 56, "Service for SMTP", "If you turn it on")
    d.box(500, 154, 180, 208, "Pod gantry-0", "One, never two", "No root, no capabilities", "File system read-only", "No token for the cluster", "The sandbox of Gantry", "works inside of it", line=GOOD)
    d.box(724, 154, 168, 56, "Volume: data", "A disk, not NFS")
    d.box(724, 230, 168, 56, "Volume: backups", "Copy it elsewhere too")
    d.box(724, 306, 168, 56, "Secrets", "Password, keys, TLS")
    d.panel(956, 90, 200, 310, "What it connects to")
    d.box(972, 130, 168, 56, "Antivirus", "ClamAV")
    d.box(972, 216, 168, 56, "Identity provider", "OpenID Connect")
    d.box(972, 302, 168, 56, "SIEM, mail", "Logs, cleaned mail")
    d.arrow((208, 158), (248, 158), (248, 182), (288, 182))
    d.arrow((208, 244), (248, 244), (248, 258), (288, 258))
    d.arrow((208, 330), (248, 330), (248, 334), (288, 334))
    for y in (182, 258, 334):
        d.arrow((448, y), (500, y))
        d.arrow((680, y), (724, y), both=y != 334)
    d.arrow((590, 362), (590, 384), (932, 384), (932, 330), (972, 330), dashed=True)
    d.notes(435, "One pod, because the database is a file on its disk. If a node fails, an administrator has to say that it is off before the pod moves.",
            "Keep the master key and the signing key in a Secret that also exists outside of the cluster. Without the master key, the data cannot be read.",
            "Network policies count only if the network plugin of the cluster enforces them, such as Calico or Cilium.")
    d.save()


def mail():
    d = Drawing("07-deployment-mail", 1180, 500, "In the way of mail", "Gantry stands between the filter that knows senders and the server with the mailboxes.")
    d.box(24, 130, 170, 74, "Internet", "Other mail servers", line=STOP)
    d.box(254, 130, 200, 92, "Spam filter", "Who sent it?", "SPF, DKIM, DMARC,", "blocklists, phishing")
    d.box(514, 110, 260, 146, "Gantry", "What is in it?", "Scans each attachment, writes it", "again, checks markings and data.", "Passes the mail on, and answers only", "when the next server has it.", line=GOOD)
    d.box(834, 130, 200, 92, "Mail system", "Exchange, Microsoft 365,", "Postfix. Takes mail from", "Gantry only.")
    d.box(1074, 148, 82, 56, "People", "")
    d.arrow((194, 167), (254, 167))
    d.arrow((454, 167), (514, 167))
    d.arrow((774, 167), (834, 167), color=GOOD)
    d.arrow((1034, 176), (1074, 176), color=GOOD)
    d.box(514, 310, 260, 74, "Held", "Under Transfers, for reviewers.", "The sender hears 550.", line=STOP)
    d.box(114, 310, 340, 74, "The sender's server waits", "Antivirus or mail system down: it hears 451", "and tries again for days. Nothing is lost.")
    d.arrow((644, 256), (644, 310), color=STOP)
    d.arrow((540, 256), (540, 284), (354, 284), (354, 310), dashed=True)
    d.notes(425, "Port 25 of the filter leads to port 2525 of Gantry. Use encryption (STARTTLS) on both sides, and let only the filter connect.",
            "Microsoft 365: the connector knows Gantry by its public address. Enhanced filtering tells Microsoft who really sent the mail.",
            "If a reviewer approves a held mail, Gantry sends it on. The sender has heard 550 by then.")
    d.save()


def identity():
    d = Drawing("08-identity-and-duties", 1180, 560, "Who may do what", "Clearance decides what somebody can see. The role decides what they can do. No role gets around the separation of duties.")
    d.panel(24, 90, 250, 330, "Sign-in")
    d.box(40, 128, 218, 74, "Identity provider", "Entra ID, Okta, Keycloak.", "Groups give role and clearance")
    d.box(40, 216, 218, 74, "Local account", "Password, and a passkey", "or a code from an app")
    d.box(40, 304, 218, 74, "API key", "Read, write, or", "administer. Can expire")
    for n, (title, *lines) in enumerate([
        ("Everybody", "Send files, see their own transfers,", "clean files, read results"),
        ("Approver", "See held files up to their clearance,", "approve or reject what others sent"),
        ("Auditor", "Read records and the audit log,", "monthly check. Cannot approve"),
        ("Administrator", "Policies, accounts, connections.", "Urgent override, if the policy allows it"),
    ]):
        d.box(330, 100 + 82 * n, 320, 70, title, *lines, line=GOOD if n == 1 else LINE)
    d.panel(706, 90, 450, 330, "What no role gets around")
    d.box(722, 128, 418, 56, "Own files", "Nobody approves what they sent or sponsored", line=STOP)
    d.box(722, 200, 418, 56, "Clearance", "What is marked higher is not shown, not even in a search", line=STOP)
    d.box(722, 272, 418, 56, "One-way policies", "An override cannot send a file down", line=STOP)
    d.box(722, 344, 418, 56, "Second administrator, if you turn it on", "Changes to rules wait for somebody else", line=STOP)
    d.arrow((274, 255), (330, 255))
    d.arrow((650, 255), (706, 255))
    d.notes(455, "Not covered: two people who work together, or one person with two accounts. Look at the list of accounts regularly.",
            "Whoever administers the host can read the data and change the program. Encryption at rest helps against a stolen disk, not against them.",
            "Send the audit log to a SIEM that these people do not administer.")
    d.save()


def supply():
    d = Drawing("09-build-and-release", 1180, 470, "From the source to your server", "What is checked on the way, and what you can check yourself.")
    d.box(24, 110, 250, 126, "Source", "Public repository", "Libraries locked to versions", "Known vulnerabilities stop", "a change: cargo audit, npm audit")
    d.box(324, 110, 250, 126, "Checks for each change", "Lint, tests on Linux, proofs,", "image starts, sandbox tested,", "scan of the image,", "Helm and systemd installation")
    d.box(624, 110, 250, 126, "Release", "Only from a tag on the main", "branch for which CI passed.", "Signed by the workflow, with", "a list of components")
    d.box(924, 110, 232, 126, "Your server", "Check the signature, also", "without a network. Test the", "sandbox, send samples:", "the acceptance test", line=GOOD)
    for x in (274, 574, 874):
        d.arrow((x, 173), (x + 50, 173))
    d.box(324, 290, 250, 74, "Run by hand", "28 fuzzers, browser tests,", "comparison with real files")
    d.arrow((449, 290), (449, 236), dashed=True)
    d.box(624, 290, 250, 74, "Record of the build", "Which commit and workflow", "a file came from (SLSA)")
    d.arrow((749, 236), (749, 290), dashed=True)
    d.notes(405, "The signature says that a file came from the release workflow of this repository, at the version that you name.",
            "Two builds of the same commit are not the same byte for byte yet, so a build of your own cannot be compared with ours.")
    d.save()


if __name__ == "__main__":
    for draw in (logical, life, trust, dmz, diode, kubernetes, mail, identity, supply):
        draw()
    if TOO_LONG:
        sys.exit("\n".join(TOO_LONG))
    print("drawn:", ", ".join(sorted(path.name for path in IMAGES.glob("*.svg"))))
