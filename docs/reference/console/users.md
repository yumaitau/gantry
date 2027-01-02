# Users

> Route: `/admin/users` (single sign-on: `?tab=sign-on`) · Source: `frontend/src/pages/UsersPage.tsx`, `frontend/src/components/{AccountDialog,SingleSignOn}.tsx` · Access: administrators only

## Purpose and access

Create, change, and delete accounts, and let people sign in through your identity provider. Others do not see the page in the menu, and get **Access restricted** if they open its address.

If the server needs a second factor (`GANTRY_REQUIRE_MFA`) and you did not use one, the page says "Sign in with a second factor to change accounts.", and accounts cannot be changed.

## Accounts

| Column | Content |
| --- | --- |
| **Username** | With **Disabled** if the account is not active |
| **Roles** | `Administrator`, `Approver`, `Auditor`, or `Analyst` for none of these. Hover for all roles that are stored. A date below them says [when they end](#confirm-roles). |
| **Name** | And the email address |
| **Clearance** | The highest marking that they can see |
| **Signs in with** | `Password and code`, `Password only`, or `Single sign-on` |
| **Last sign-in** | `Never` if they have not signed in yet |

### Create an account

1. On the tab **Accounts**, click **Create user**.
2. Enter a **Username**. Its spelling cannot be changed later, and the name of a deleted account cannot be used again.
3. Enter a **Name** and **Email** if you like. Without a name, the username is shown.
4. Choose the **Clearance**. They cannot see anything that has a higher marking.
5. Tick the roles that they need:

   | Role | What it allows |
   | --- | --- |
   | **Administrator** | Change every setting and account, and review transfers |
   | **Approver** | Approve or reject transfers that somebody else submitted |
   | **Auditor** | See all transfers and, with the highest clearance, the audit log. Not approve. |

   Without any of these, they are an analyst: they can submit files and see what their clearance allows.
6. Enter a **First password**, and give it to them in a safe way. **Ask for a new password at first sign-in** is ticked: until they have chosen one, they can do nothing else.
7. Click **Create user** at the end of the form.

### Edit an account

Click the pencil. **New password (optional)** can stay empty.

- **Reset**, next to **Two-factor authentication**, is for somebody who lost their device. Check first that it is really them who is asking. They are signed out, their API keys are deleted, and they can sign in with only their password until they set it up again.
- Untick **Account is active** to keep somebody out. Their files and history stay. When they try to sign in, Gantry says that the username or password is wrong.
- Two accounts cannot differ only in capital letters, and an email address has to be one. Gantry refuses both when you save.
- Before an account loses rights or is turned off, the question names the partners whose links end with it. Somebody else has to make new ones.
- People who approve transfers cannot change their own email address. Gantry uses it so that nobody decides about their own mail.
- Your own account only has the name and email here, so that nobody locks themselves out. Change your password on [Account](account.md).

If a change takes something away or sets a password, Gantry asks first (**Save and sign out**): they are signed out everywhere, their API keys are deleted, their share links stop working, and workflows that they made are turned off.

The last active administrator cannot lose the role: `This is the only active administrator; promote another user first`. Administrators who **Cannot sign in** do not count. The last one who signs in without Entra ID cannot lose the role either, be turned off or be deleted: `This is the only administrator who can sign in when Entra ID fails`. Make another one first, with a password. Where two administrators must agree, two of them have to remain.

### Confirm roles

With [`GANTRY_CONFIRM_ROLES_DAYS`](../CONFIGURATION.md#--confirm-roles-days--gantry_confirm_roles_days), administrators, approvers, and auditors lose their roles after that time. The date is below their roles, such as **Until 27 Dec 2027**. It is red in the last 30 days, and the page names these people at the top. If Gantry can send mail, it tells the administrators 30 and 7 days before.

Click **Confirm** if somebody still needs their roles. They then have the full time again from today. If they do not, take the roles away with the pencil, or let them end. You cannot confirm your own roles: another administrator has to.

### Delete an account

Click the bin, then **Delete user**. They are signed out, and their API keys stop working. It cannot be undone, and the username can never be used again. You cannot delete your own account.

### Not on this page

Clearances with caveats or groups, and the groups of a user. Set them through the API as an administrator, for example with `POST /api/v4/user/{username}` and `{"classification": "SECRET//REL AUS, NZ"}`. Only the fields that you send change.

## Single sign-on

Microsoft Entra ID SAML is the only SSO option. Local accounts retain their keys. After an upgrade from 0.1.5 or older, Gantry does not start while an OpenID Connect sign-in is in use, until `GANTRY_RETIRE_OIDC_SIGN_IN=true` is set. That ends the sessions and revokes the API keys of the accounts that used it. [Review and link those accounts](../../ENTRA_SAML.md#move-existing-accounts) before provisioning new users.

In the list of users, these accounts have **Cannot sign in**. Instead of linking one, you can [give it a password](../../ENTRA_SAML.md#without-entra-id). It can still be linked later, and then the password ends.

If somebody has another object ID in Entra ID now, or the wrong person was linked, open the account and choose **End link**. [When a link stops working](../../ENTRA_SAML.md#when-a-link-stops-working).

### Add a provider

Follow the [Entra ID setup and migration guide](../../ENTRA_SAML.md). The form shows the identifier and reply URL for your enterprise application. Supply its tenant ID and public signing certificate. Use group object IDs for role and clearance mappings.

## API

- `GET /api/v4/user/list`, `GET`, `POST`, `DELETE /api/v4/user/{username}`: accounts. With `create_only: true`, an existing account is not changed (`409`).
- `DELETE /api/v4/user/{username}/mfa`: reset the second factor
- `DELETE /api/v4/user/{username}/sign-on`: end the link to Entra ID
- `POST /api/v4/user/{username}/confirm-roles`: confirm that somebody still needs their roles
- `POST /api/v4/user/{username}/passkey-code`: make a code for a passkey
- `GET /api/v4/auth/sso/providers`, `PUT`, `DELETE /api/v4/auth/sso/providers/{id}`: providers

An API key needs the `E` permission of an administrator for these.
