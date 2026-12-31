# Guide 02: Administrator setup

At the end of this guide, a new Gantry is ready for real work. It uses your markings, has accounts with the right roles, scans files with an antivirus engine, sends its log to your SIEM, and makes backups. The last part is a checklist to go through before you let people in.

## Who this is for

Administrators of a new Gantry. For some steps, you need somebody who can change the settings of the server and restart it. This guide calls these **server settings**.

## Before you start

- Gantry is installed. See the [administrator guide](../ADMIN_GUIDE.md) for the ways to do that.
- People reach it over HTTPS.
- You know which markings your organisation uses. **Decide this before the first start.** Later, Gantry refuses to change them once files have a marking.
- You have the names of at least two other people who will be administrators.

## Steps

Keep this order. Later steps depend on earlier ones.

### Start with the right markings

1. **Set the marking scheme.** Before the first start, set the server setting `GANTRY_CLASSIFICATION_PRESET`. Use `au_pspf_ism` for Australian Government markings, or `tlp` for the Traffic Light Protocol. Without it, Gantry uses TLP.
2. **Set the first password.** Set `GANTRY_ADMIN_PASSWORD` to a long random password, and start Gantry. If it listens only on its own computer and you set no password, Gantry makes one. It is in the file `bootstrap-admin-password.txt` in the data directory.
3. **Sign in.** The username is `admin`. If Gantry made the password, it asks you for a new one. If you set it yourself, change it now: click your name, then **Account**, and use **Change password**.
4. **Check the markings.** Open **Triage → Submit**, and look at the list **Classification**. It must have your markings. If not, stop here. Correct the setting before anybody adds files.

### Add administrators and turn on the second factor

**Give yourself an email address first.** Open **System → Users**, click `admin`, and replace `admin@gantry.local`, which gets no mail. Then set `GANTRY_NOTIFY_SMTP_ADDR` to your mail server ([how](../reference/CONFIGURATION.md#gantry_notify_smtp_addr-and-gantry_notify_smtp_from)). Without both, only the log says when the disk is full, a backup failed, or a file waits for a reviewer.

5. **Set up your own second factor.** Follow [Guide 01](01-getting-started.md). For passkeys, first set `GANTRY_PUBLIC_URL` to the address that people enter in the browser.
6. **Create the other administrators.** Open **System → Users**, and click **Create user**. Fill in **Username**, **Email**, **Clearance**, and **First password**. Tick **Administrator**. Leave **Ask for a new password at first sign-in** ticked. Click **Create user**.
7. **Let them sign in** and set up their second factor.
8. **Make the second factor a must.** When at least two administrators have one, set `GANTRY_REQUIRE_MFA=true`. From then on, reviewing files and changing settings needs a second factor.

### Connect the antivirus

**Until an antivirus is connected, Gantry holds files and mail by default.** Empty files and files cleared by the safelist are exempt from the antivirus requirement. Other checks still apply. Built-in signatures alone do not count as an antivirus.

9. **Set the address of the engine.** For ClamAV, set `GANTRY_CLAMD_ADDR`, and set `GANTRY_CLAMAV_FAIL_CLOSED=true`. For Microsoft Defender on the same server, set `GANTRY_MDE_LOCAL_CMD` and `GANTRY_MDE_LOCAL_FAIL_CLOSED=true`. Restart Gantry.
10. **Test it.** Open **System → Status**. On the tab **Health**, find the engine under **Antivirus and threat intelligence**, and click **Test**. It must say **Works**.

![The Services page, with engines that have no address yet marked as Not set up](../assets/screenshots/05-services.png)

On **Detection → Services**, an engine without an address says **Not set up**. ClamAV is set up in this picture, and the three others are not.

**If you have to work without an antivirus,** for example because another system scans everything: open **System → Status**. At the top, click **Let files go without an antivirus…**, write why, and confirm. With two administrators, the other one has to agree. Your name, the day, and the reason stay at the top of **Status** and **Overview**. With outgoing mail configured, Gantry emails active administrators who have an address. The same place ends it again. End it once an antivirus is set up, because it does not end by itself.

![Status says that no antivirus is set up, and asks for the reason before files go without one](../assets/screenshots/19-no-antivirus.png)

### Create accounts and roles

11. **Create an account for each person** under **System → Users**. Give each person only the roles that they need:

| Role | What it allows |
| --- | --- |
| None of them | Submit, clean, and send files. See what the clearance allows. |
| **Approver** | Approve or reject files that somebody else sent |
| **Auditor** | See all transfers and do the monthly check, but not approve. With the highest clearance, also read the audit log. |
| **Administrator** | Change all settings and accounts, and review files |

12. **Have enough reviewers.** Nobody can approve their own file. You need at least two people who can review, so that one can decide about files of the other.

### Connect single sign-on (optional)

13. **Register Gantry with your provider** as a web application. The redirect address is `https://<your Gantry>/api/v4/auth/oidc/callback`. Put the client secret into a server setting whose name starts with `GANTRY_OIDC_`, and restart Gantry.
14. **Add the provider.** Open **System → Users → Single sign-on**, and click **Add provider**. Fill in **Name**, **Issuer URL**, **Client ID**, and **Variable with the client secret**. The last one is the name of the setting, not the secret.
15. **Map your groups.** Open **Roles and clearance from groups**, and say which group gets which role and clearance. For Entra ID, enter the object IDs of the groups.
16. **Think about two tick boxes.** Tick **Create an account when someone first signs in** if people have no account yet. Tick **This provider always asks for a second factor** only if that is true for everybody. Gantry cannot check it. Entra ID needs this tick.
17. **Click Save, sign out, and try the new button** on the sign-in page. Keep one administrator who signs in with a password.

### Send results and the audit log to a SIEM

![The tab Connections of the System status page, with the button Add destination](../assets/screenshots/06-siem-status.png)

18. **Add the destination.** Open **System → Status → Connections**. Under **Results go to**, click **Add destination**. Choose the **Kind**, enter a **Name**, and fill in the fields for that kind.
19. **Tick Also send the audit log.** Somebody who changes the log in Gantry cannot change that copy.
20. **Click Add destination, and then Test** in the new row. Look in your SIEM for the test event.

Gantry keeps back events with a high marking: `TLP:AMBER+STRICT` and `TLP:RED`, or `PROTECTED` and above. If your SIEM is approved for them, set `GANTRY_SIEM_ALLOW_RESTRICTED=true`.

### Make backups

21. **Choose a folder** on another disk, and set `GANTRY_BACKUP_DIR` to it. Gantry then makes a backup every 24 hours and keeps 30.
22. **Keep the keys in another place.** The files `agency_signing_key.pem` and, with encryption, `gantry.master.key` are not in the backup. Without the second one, an encrypted backup cannot be read.
23. **Check it.** **System → Status → Health** shows **Last good backup**. Copy the backups to another machine too, and try to restore one. See [Backup and recovery](../BACKUP_AND_DR.md).

### Set the rules, then ask for two administrators

24. **Set your policies and profiles** with [Guide 08](08-policies-and-profiles.md).
25. **Turn on two administrators.** Set `GANTRY_TWO_ADMINISTRATORS=true`, and restart Gantry. From then on, a second administrator approves each change to the rules on the page **System → Changes**. Have three administrators, so that work goes on when one is away.

```mermaid
flowchart LR
  A[First administrator saves a change] --> B[It waits under Changes]
  B --> C{Second administrator}
  C -->|Approve| D[Gantry makes the change]
  C -->|Refuse| E[Nothing changes]
  B -->|7 days or a restart| E
```

## What good looks like

Go through this list before you let people in:

- [ ] The markings are the right ones.
- [ ] The password of `admin` was changed, and `GANTRY_NO_AUTH` is not set.
- [ ] Two or more administrators have a second factor, and `GANTRY_REQUIRE_MFA` is on.
- [ ] **Health** shows **Sandbox** as **On**, and the antivirus answers.
- [ ] A test file was sent by one person and approved by another.
- [ ] The test event and an entry of the audit log arrived in the SIEM.
- [ ] **Last good backup** has a date, the keys are in another place, and one restore was tried.
- [ ] An auditor has an account for the [monthly check](12-monthly-log-check-and-audit.md).

## If something goes wrong

| What you see | What to do |
| --- | --- |
| Gantry does not start, and the log says `classification preset mismatch` | The data has files with other markings. Set the first scheme again, or start with an empty data directory. |
| You sign in, and the sign-in page comes back | You opened Gantry with `http` while secure cookies are on. Use the `https` address. |
| `Cross-origin state-changing request rejected by CSRF protection` | The proxy in front of Gantry changes the `Host` header. Let it pass on the original one. |
| `No antivirus is set up. Files and mail are held by default` | Set the address of an engine (step 9). Look for a mistyped name of the setting. |
| **Does not answer, so files are held** | Gantry cannot reach the antivirus. Start the engine or correct its address. |
| Single sign-on does not work | Open **System → Status → Audit log**, and type `auth.oidc`. The entry has the reason. |
| `This is the only active administrator; promote another user first` | Create another administrator first. |
| `Another administrator has to approve this change.` | Two administrators are on. Ask the other one to open **System → Changes**. |

Two limits: people who can change server settings or files of the server do not need a second administrator. And Gantry does not connect to Active Directory by itself. Use single sign-on for that.

## Next

- [Guide 08: Policies and profiles](08-policies-and-profiles.md)
- [Guide 13: Email and web gateways](13-email-and-web-gateways.md)
- [Guide 12: Monthly log check and audit](12-monthly-log-check-and-audit.md)
- All details: [Users](../reference/console/users.md), [System status](../reference/console/status.md), [Changes](../reference/console/changes.md), [Configuration](../reference/CONFIGURATION.md)
