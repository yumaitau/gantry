# Account

> Route: `/account` · Source: `frontend/src/pages/AccountPage.tsx`, `frontend/src/components/{Passkeys,SecondFactor}.tsx` · Access: any signed-in user, for their own account

## Purpose and access

See your profile, choose a light or dark theme, change your password, set up a passkey or codes from an app, and make API keys. Open it from the menu under your name, at the top right.

**Profile** shows your username, name, clearance, and role: `Administrator`, `Approver`, `Auditor`, or `Analyst` for somebody who has none of these. Only an administrator can change them, on [Users](users.md).

**Theme** is kept in this browser, and does not follow you to another one.

## Change password

1. Enter your **Current password**, a **New password**, and the **New password again**. The rule for passwords is below the fields: at least 8 characters, or 15 with `GANTRY_ISM_PASSWORD_POLICY=true`. Common passwords are refused.
2. Click **Change password**, and confirm.

You stay signed in here. You are signed out on your other devices, all of your API keys are deleted, your share links stop working, and workflows that you made are turned off.

People who use single sign-on change their password at their identity provider. With `--no-auth`, the form is off, and says "Gantry runs without sign-in".

## Two-factor authentication

After your password, Gantry asks for a passkey or for a code. A passkey is better, because false pages cannot ask for it.

### Passkeys and security keys

1. Click **Add**, give it a **Name**, and enter **Your password**. If you use codes from an app, enter one. If this server needs passkeys and you did not sign in with one, it also needs a **Code from an administrator**.
2. Click **Continue**, and use your fingerprint, your face, or your security key when the browser asks.

With the first one, you are signed out everywhere else, and your API keys end. From then on, Gantry asks for it at each sign-in, and not for codes. Add a second one on another device: if you lose the only one, you need a recovery code, or an administrator who helps you.

**Remove** needs your password. It also ends your other sessions and your API keys. If you lost a passkey, sign in with another one or a recovery code, add a new one, and then remove the lost one.

If there is no **Add**, the page says why: passkeys work only at the address that the server is set up for (`GANTRY_PUBLIC_URL`). See [Passkeys](../../PASSKEYS.md).

### Codes from an app

After your password, Gantry asks for a code from an app on your phone.

1. Click **Set up**, enter **Your password**, and click **Continue**.
2. Scan the QR code with your authenticator app, or enter the key next to it.
3. Click **Copy all** and keep the 8 recovery codes. Each works once if you lose the app, and Gantry shows them only now.
4. Enter a code from the app, and click **Turn on**.

Turning it on signs you out on your other devices and deletes your API keys.

If you leave before the last step, it says "Enter a code from the app to finish". Enter a code, or click **Set up again** for a new key, or **Cancel** to stop.

**Turn off** needs your password and a code from the app or a recovery code. If you lost both, an administrator can reset it on [Users](users.md#edit-an-account).

**If you use single sign-on**, your identity provider asks for the second factor, and there is nothing to set up here. The page says whether the provider confirmed it at this sign-in. That matters only where the server needs a second factor (`GANTRY_REQUIRE_MFA`).

## API keys

For scripts and other programs. They send the key as `Authorization: Bearer <key>`, or as `X-User: <username>` and `X-Apikey: <key>`.

1. Enter a **Name** that is not in the table yet.
2. Under **What the key may do**, tick what it needs.
3. Click **Make a key**.
4. Copy the key and click **Done**. It is shown only once; Gantry keeps only a hash of it.

| Permission | API | What it allows |
| --- | --- | --- |
| **Read** | `R` | Look things up. Enough for an agent that only searches. |
| **Write** | `W` | Submit files, and change alerts and transfers that are open to you |
| **Full access** | `E` | Everything that you can do, including administration, and the other two. Only administrators see it. |

A key acts as you, with your clearance. A key with only **Write** cannot list submissions.

**Revoke** asks first. Whatever uses the key stops working at once.

## Messages

| Message | Meaning |
| --- | --- |
| `Current password is incorrect`, `Invalid current password` | Try again. After several attempts you have to wait. |
| `The password must have at least …`, `Many people have this password …` | The new password is too short, or easy to guess |
| `Invalid TOTP verification code` | Wait for the next code. Check that the clock of the phone is right. |
| `TOTP code has already been used; …` | Each code works once. Wait for the next one. |
| `API key name must be at most 128 bytes without control characters` | Choose another name |

## API

- `GET /api/v4/user/whoami`: the profile
- `GET`, `POST /api/v4/user/{username}`: the names and permissions of keys, and a new password (`current_password`, `password`)
- `GET /api/v4/auth/mfa/status`, `POST /api/v4/auth/mfa/enroll`, `/verify`, `/disable`: two-factor authentication, for a signed-in browser and not for API keys
- `POST /api/v4/auth/apikey`, `DELETE /api/v4/auth/apikey/{name}`: make and revoke a key. A name in use gives `409`.
