# Guide 01: Getting started

At the end of this guide, you are signed in to Gantry. Your account has a second factor, so a stolen password alone does not open it. You also know where to find the pages that you need.

## Who this is for

Everybody who uses Gantry for the first time.

## Before you start

- Have the address of your Gantry, your username, and your password. If your organisation uses single sign-on, you need your work account instead.
- Have your phone with an authenticator app, or a device for a passkey. A passkey uses your fingerprint, your face, or a security key.
- Have a safe place for recovery codes, such as a password manager.

## Steps

### Sign in

![The sign-in page, with fields for username and password and the button Sign in](../assets/screenshots/00-login.png)

1. **Open Gantry.** Enter its address in your browser. You see the page **Sign in**.
2. **Enter your name and password.** Fill in **Username** and **Password**, and click **Sign in**. If you use single sign-on, click the button **Continue with** and the name of your provider instead, and sign in there.
3. **Choose your own password, if Gantry asks for it.** This happens when somebody else gave you the password. Fill in **Password you were given**, **New password**, and **New password again**. Click **Set password and continue**.

You now see the page **Overview**.

### Set up a second factor

If you use single sign-on, skip this part. Your organisation's sign-in page asks for the second factor.

4. **Open your account.** Click your name at the top right, and then **Account**.
5. **Choose one of these ways.** A passkey is better, because a false sign-in page cannot steal it.

**With a passkey or security key:**

- Under **Passkeys and security keys**, click **Add**.
- Enter a **Name** for the device, such as `Work laptop`, and **Your password**.
- Click **Continue**, and do what your browser asks.
- Add a second passkey on another device. You need it if you lose the first one.

**With an authenticator app:**

- Under **Codes from an app**, click **Set up**. Enter **Your password**, and click **Continue**.
- Scan the picture with your authenticator app, or type the key into the app.
- Click **Copy all**, and keep the recovery codes in a safe place. Gantry shows them only now. Each code works once.
- Enter **The 6 digits that the app shows**, and click **Turn on**.

6. **Try it.** Click your name, and then **Sign out**. Sign in again. With a passkey, you see `Use your passkey or security key now.` With an app, you see the field **Authenticator code**. Enter the code, and click **Verify and sign in**.

### Find your way

![The Overview page, with the list of pages at the left, the search field at the top, and the account menu at the top right](../assets/screenshots/01-dashboard.png)

7. **Look at the list on the left.** It has four groups:

| Group | What is in it |
| --- | --- |
| **Clean & transfer** | Clean a file, send files, bring files from a drive, and the rules for files |
| **Triage** | Submit a file for analysis, see results and alerts |
| **Detection** | The scanners, rules, and lists that find malware |
| **System** | The state of the server. Administrators also have **Users**. |

8. **Try the search.** Press the `/` key on any page. Type a file name or a hash, and press Enter.
9. **Look at your profile.** Under **Account**, the part **Profile** shows your **Clearance** and your **Role**. If one is wrong, tell your administrator. You cannot change them yourself.
10. **Sign out when you finish.** Click your name, and then **Sign out**.

## What good looks like

- Signing in asks for your password and then for your second factor.
- **Account** lists your passkey, or it says **On** under **Codes from an app**.
- Your **Role** is what you expect: **Analyst**, **Approver**, **Auditor**, or **Administrator**. **Analyst** means that you have no special role.

## If something goes wrong

| What you see | What to do |
| --- | --- |
| `Invalid username or password` | Check both, also capital letters in the username. Gantry shows the same message if your account is turned off. Then ask your administrator. |
| `Too many failed login attempts; please wait before retrying` | Wait five minutes, and try again. |
| `Invalid MFA verification or recovery code` | Wait for the next code in the app. Check that the clock of your phone is right. |
| You lost your phone or your passkey | Click **Use recovery code**, and enter one of your codes. Without a code, ask an administrator to reset your second factor. |
| There is no button **Add** for a passkey | The server is not set up for passkeys, or you opened it at another address. The page says which. Use codes from an app, or ask your administrator. |
| The page asks for a **Code from an administrator** | Your server needs passkeys. An administrator makes the code and gives it to you in person. It works for one day. |
| You were signed out | Gantry signs you out after 15 minutes without activity, unless your administrator chose another time. What you typed and did not save is lost. |
| `Gantry cannot be reached` | Check your network. Click **Try now**. If it stays, tell your administrator. |
| **Not updating** at the bottom of the list | New results do not appear by themselves until the connection is back. Reload the page. |

Two things to know:

- When you set up a second factor or change your password, Gantry signs you out on your other devices and deletes your API keys.
- Passkeys have been tested by programs, and not yet with a physical security key or a phone. Try your own device before you depend on it.

## Next

- [Guide 03: Clean a file](03-clean-a-file.md)
- [Guide 04: Send a file](04-send-a-file.md)
- [Guide 09: Investigate a file](09-investigate-a-file.md)
- All details: [Sign in](../reference/console/login.md), [Account](../reference/console/account.md), [Passkeys](../PASSKEYS.md)
