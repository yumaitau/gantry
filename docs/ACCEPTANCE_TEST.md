# Acceptance test

How to find out whether Gantry does what it says, on your own server, before you let it guard anything. No step needs our help or our word. [Security assurance](SECURITY_ASSURANCE.md) has the claims behind them.

Use a server that is set up as the real one will be, but is not in use yet: the samples cause alerts, and stay in the list of transfers.

| Step | Passed if |
| :--- | :--- |
| [1. Check what you downloaded](#1-check-what-you-downloaded) | The signature is right, and a changed list is refused |
| [2. Try to break out of the sandbox](#2-try-to-break-out-of-the-sandbox) | Four attempts end with `159`, and the fifth is refused |
| [3. Send samples through it](#3-send-samples-through-it) | All 15 are as expected |
| [4. Use your own files](#4-use-your-own-files) | Your files still work, and nothing active is left in them |
| [5. Take the antivirus away](#5-take-the-antivirus-away) | Nothing gets out |
| [6. Tamper with the audit log](#6-tamper-with-the-audit-log) | The change is found |
| [7. Watch the network](#7-watch-the-network) | Gantry connects only to what you set |
| [8. Lose the server](#8-lose-the-server) | You are back with everything, in the time that you have |

## 1. Check what you downloaded

Follow [Releases](RELEASES.md#check-what-you-downloaded). Then add a letter to `SHA256SUMS` and check it again: `cosign verify-blob` has to fail now.

## 2. Try to break out of the sandbox

On the server, as the user that Gantry runs as. With Docker, put `docker exec <container>` in front, and `/usr/local/bin/gantry` for `gantry`.

```bash
gantry --sandbox-selftest; echo "exit $?"
for attempt in open socket exec signal; do
  gantry --sandbox-selftest --sandbox-selftest-probe "$attempt"; echo "$attempt: exit $?"
done
gantry --sandbox-selftest --sandbox-selftest-probe open-for-pictures; echo "exit $?"
```

The first has to say `"seccomp_supported":true` and end with `0`. The others lock a process as for a file from outside, and then try to open a file, open a connection, start a program, and send a signal. The kernel has to kill each of them: `exit 159`. Anything else means that the sandbox does not work there, and that you must not use this server for files that you do not trust.

The last one is for the process that reads text in pictures. It gets an error when it tries to open a file, so it has to say `refused` and end with `0`.

This shows that the lock works on this server, not that Gantry uses it. As an administrator, open **Status**, or ask for `/api/v4/system/status/`: `sandbox_mode` has to begin with `out-of-process (seccomp-bpf`.

## 3. Send samples through it

[`scripts/acceptance-test.py`](../scripts/acceptance-test.py) sends 14 harmless samples as transfers, among them the antivirus test file, a script, macros, locked and damaged archives, a program, and marked text, and then tries to approve one of its own. It needs only Python 3.9, and is short enough to be read first.

Make an API key with **R** and **W** under **Account**, for somebody who may approve transfers.

```bash
read -rs GANTRY_API_KEY && export GANTRY_API_KEY
python3 scripts/acceptance-test.py --url https://gantry.example.org \
  --classification OFFICIAL --protected-marking PROTECTED --json-out samples.json
```

- `--policy` and `--profile` choose your own policy. A policy that asks for approval of everything also holds the two harmless files, and the script says so.
- `--ca-file` is for a server with a certificate by your own authority.
- **An ordinary file requires an antivirus by default.** Start with an empty Gantry that has none, and send a note: it has to be held, and **Status** has to say why.
- **The antivirus test file is also in Gantry's own rules.** That it is held does not show that your antivirus works. Look into the log of the antivirus: it has to have found it too.
- **See it fail once.** With `--protected-marking OFFICIAL`, the marked files may go where they are sent, so the script has to report two failures. Otherwise its other answers are worth nothing.

These samples go through the API. For the mail gateway, the script [sends them as mails](EMAIL.md#try-it) with `--smtp`. The web gateway, connectors, and shares have their own settings: send the same kinds of files through each that you use. Our own results for all of them are in the [assurance matrix](ASSURANCE_MATRIX.md).

## 4. Use your own files

Take files that your people really exchange, also the large and the odd ones. [`scripts/cdr-gauntlet.py`](../scripts/cdr-gauntlet.py) cleans every file in a folder, and looks at the results with programs that are not ours: LibreOffice, Poppler, and others, which you install before. It compares the number of pages, and how the first one looks before and after. It says so if it could not compare a file, and lists those that the policy refuses.

```bash
python3 scripts/cdr-gauntlet.py --url https://gantry.example.org --corpus-dir ./our-files --json-out ours.json
```

Then open some of the cleaned files yourself. A filter that breaks files gets switched off sooner or later.

If you have a laboratory with real malware, use it here, with your antivirus connected.

## 5. Take the antivirus away

Stop the antivirus, or block the way to it, and run step 3 again with `--scanner-is-down`. Every sample has to be held, also the harmless ones: Gantry noticed that nobody scanned them. Start it again, and run step 3 once more.

This needs a connected engine: Gantry cannot miss one that you never set up.

## 6. Tamper with the audit log

On a copy, never on the real one:

```bash
systemctl stop gantry
cp -a /var/lib/gantry /tmp/copy
gantry --data-dir /tmp/copy --verify-audit-log; echo "exit $?"      # valid, exit 0

sqlite3 /tmp/copy/gantry.db "UPDATE audit_log SET actor='nobody' WHERE id=3"      # refused by the database
sqlite3 /tmp/copy/gantry.db "DROP TRIGGER trg_audit_log_no_update; UPDATE audit_log SET actor='nobody' WHERE id=3"
gantry --data-dir /tmp/copy --verify-audit-log; echo "exit $?"      # names entry 3, exit 1
rm -r /tmp/copy
systemctl start gantry
```

**What this cannot find:** if somebody deletes the last entries, the rest is still a whole chain. With `GANTRY_SIEM_AUDIT_EVENTS`, your log server gets each entry with its number and its hash, and has more of them than Gantry then. Check that it got those of step 3.

## 7. Watch the network

While you repeat step 3, look at the connections that the server opens, at your firewall or with

```bash
# On the server: everything that leaves it, but not the answers to those who use it. Add your other ports.
tcpdump -n -Q out 'not (tcp and (src port 443 or src port 8080 or src port 22))'
```

You should see your antivirus, your log server, your name server, and whatever else you connected, and nothing more, over IPv4 or IPv6. Then block everything else.

## 8. Lose the server

Restore a backup on another machine as in the [guide](BACKUP_AND_DR.md), with the keys from where you keep them, and note how long it takes. Encrypted files cannot be read without the master key.

## Write it down

Keep the version (`gantry --version`), the settings, the results in `samples.json` and `ours.json`, and who did it when. Repeat steps 2, 3, and 5 after each update: they take a few minutes.

If something is not as this page says, tell us. If it could help an attacker, use the [private way](../SECURITY.md).
