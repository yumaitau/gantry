# Sign in with Microsoft Entra ID

Gantry accepts SAML 2.0 from a Microsoft Entra ID public-cloud tenant. Start on the Gantry sign-in page. Local accounts keep their passwords, passkeys, authenticator codes and API keys.

**The server needs no connection to Microsoft for this.** The browser goes to Microsoft at `login.microsoftonline.com` and brings the signed answer back to Gantry. So the browser of each person has to reach both. In a network where browsers cannot reach Microsoft, use local accounts with passkeys or authenticator codes.

## Before upgrading

**Who is affected:** every installation where somebody signs in through **System → Users → Single sign-on** in 0.1.5 or older. Those connections use OpenID Connect and can point to any provider, such as Okta, Keycloak, Google or Entra ID. This version has none of them, also not for Entra ID. Only Microsoft Entra ID by SAML takes their place.

| You use | What to do |
| --- | --- |
| Only accounts of Gantry, with a password, a passkey or an authenticator code | Look at **System → Users → Single sign-on** in the version from before. If no connection is on, and nobody in the list of users has **Single sign-on** under **Signs in with**, there is nothing to do, and nobody notices a change. |
| A connection that nobody uses any more, or that somebody only tried | In the version from before, turn it off or delete it, **and** make the accounts inactive that came through it. They have **Single sign-on** under **Signs in with** in the list of users, also if the connection was deleted. The new version does not start while such a connection is on or such an account is active. Or keep the accounts, and go on with the steps below. |
| Microsoft Entra ID through OpenID Connect | Follow the steps below and set up the connection again, by SAML. |
| Another provider | There is no connection to it in this version. Stay on 0.1.5, or [let these people sign in with accounts of Gantry](#without-entra-id) and a second factor. |

**Gantry does not take a sign-in away by itself.** If such a connection is in use, the new version refuses to start, names the connections, says how many people sign in with them and which local administrators there are, with their last sign-in, and changes nothing. **If it says that fewer of them than needed ever signed in, make sure first that somebody knows their passwords.** One is needed, and two if two administrators must agree. The version from before still starts with the same data, without restoring a backup.

It goes on only after you set `GANTRY_RETIRE_OIDC_SIGN_IN=true` (or start it with `--retire-oidc-sign-in`). Then the old connections are out of use, the sessions and API keys of the people who used them end, and their accounts stay, to be linked. Local accounts keep everything. Before that, Gantry checks the settings: the master key and the signing key, the marking scheme, the certificates, the addresses, whether they are free and whether two settings name the same one, the mail gateway, the two policies of the web gateway, the text recognition and the folder for backups. A start that fails because of one of them has ended nobody's sign-in. Even with the setting, Gantry refuses if no active administrator has an account of Gantry itself, or fewer than two if [two administrators must agree](reference/console/changes.md). Schedule the change with anyone who needs to replace an automation key.

1. Back up Gantry and record the existing group mappings. Verify that you can sign in locally with an administrator account, including its second factor. If two administrators must agree, verify two local accounts.
2. Before upgrading production, rehearse on an isolated test installation of the new build with its own HTTPS origin and Entra test application. Follow the [setup steps](#configure-the-enterprise-application) below. Keep the local administrator signed in. In a private browser profile, sign in with an assigned test user and verify the expected roles and clearance.
3. On the test installation, disable the Entra connection. In a fresh browser profile, sign in locally and open **System → Users → Single sign-on**. Re-enable the connection. If two administrators must agree, the second one has to approve both: disabling it and enabling it again. If either sign-in fails, [resolve the problem](#troubleshooting) before upgrading production.
4. Install the new version on production with `GANTRY_RETIRE_OIDC_SIGN_IN=true` in its settings:
   - Service: in `/etc/gantry/gantry.env`.
   - Docker Compose: under `environment` of the service, in `docker-compose.override.yml`. In `.env` alone it does nothing if your `docker-compose.yml` is from 0.1.5 or older, because that file does not pass it on:

     ```yaml
     services:
       gantry:
         environment:
           GANTRY_RETIRE_OIDC_SIGN_IN: "true"
     ```

   - Kubernetes: `settings: { GANTRY_RETIRE_OIDC_SIGN_IN: "true" }` in the values of the chart.
5. Sign in locally, configure the production connection and [move existing accounts](#move-existing-accounts). Remove retired connections only after checking the replacement.
6. Take `GANTRY_RETIRE_OIDC_SIGN_IN` out of the settings. It has no effect any more, and the audit log has the entry `sso.retire` with the names of the connections.

**To go back before step 4,** start the version from before. Nothing was changed. **After step 4,** go back to the version from before with the backup from step 1, [in the order given there](admin/deployment-guide.md#update-and-go-back): the old sessions and keys cannot be brought back in another way.

Gantry identifies people by the connection, tenant issuer and immutable Entra object ID. It never links by email or username. Link each account explicitly to preserve its Gantry username and audit history. If access is lost, use the local administrator and follow the [rollback instructions](admin/deployment-guide.md#update-and-go-back).

## Configure the enterprise application

1. In Gantry open **System → Users → Single sign-on → Add provider**. Enter a button name, the directory (tenant) ID as a GUID and the public HTTPS origin, for example `https://gantry.example.org`. Use the same origin in the browser.
2. In **Microsoft Entra admin center → Enterprise applications** create a non-gallery application. Assign only the users or groups who need Gantry and require assignment. Select **Single sign-on → SAML**.
3. Copy **Identifier (Entity ID)** and **Reply URL (ACS)** from Gantry into **Basic SAML Configuration**. For a connection named Agency these are `https://gantry.example.org/saml/agency` and `https://gantry.example.org/api/v4/auth/saml/acs`. The identifier is an audience, not a page. Leave request signature verification off. Gantry initiates the request over HTTP-Redirect and accepts the answer by HTTP-POST.
4. Under **SAML Certificates**, choose **Sign SAML response and assertion** and **SHA-256**. Download the active **Certificate (Base64)** and paste its public contents into Gantry. Never upload a private key. Before the certificate expires, schedule a change window to switch the active certificate and replace the pin in Gantry. You can switch off a connection after expiry. Install a valid certificate before enabling it again. Saving the connection invalidates pending sign-ins.
5. For group mappings, open **Attributes & Claims → Add a group claim** in Entra. Send group object IDs in the standard groups claim. Enter the same GUIDs under **Roles and clearance from groups** in Gantry. If you choose **Groups assigned to the application**, assign the mapped groups to the application and make each user a direct member. Entra omits nested memberships in this mode. [Check the filter](https://learn.microsoft.com/en-us/entra/identity/hybrid/connect/how-to-connect-fed-group-claims) before switching existing accounts.
6. Enable **Create an account when someone first signs in** only for approved assignments, and only after you [linked the existing accounts](#move-existing-accounts), also those that got a password meanwhile. Otherwise these people get a second account at their first sign-in. With provisioning off, only identities already linked through this connection can sign in. An unmapped new account gets the user role and lowest clearance.
7. Select **This provider always asks for a second factor** only if Conditional Access enforces MFA for every assigned user. Otherwise Gantry requires a signed multiple-authentication claim to count the session as MFA.
8. Save and obtain a second administrator’s approval when required. Keep the local administrator signed in. Open a private window or a separate browser profile, start at Gantry, choose the new button, and verify the account, groups, roles and clearance. Test an unassigned account and confirm the local administrator still works.

The console selects **People can sign in with this provider** for a new connection. The API defaults to disabled when you omit the flag. Automatic account creation and trusting the provider for every second factor are both off by default. Group mappings start empty.

![Entra application settings in Gantry](assets/screenshots/26-entra-setup.png)

![Sign-in page with a configured Entra connection](assets/screenshots/28-entra-login.png)

## Move existing accounts

1. As a Gantry administrator, open **System → Users → Single sign-on**. Check **Accounts from retired sign-in connections**. Only administrators see this list. Removing an old connection does not remove the account or complete this step.
2. For each person, verify their existing account against your identity records. In the correct Entra tenant open **Users**, select the person and copy their **Object ID**. Check the tenant and object with a second person. Do not use the application ID, email or group ID.
3. Choose the **Existing account** and the enabled **Entra connection**. Paste the **User object ID**, choose **Link account** and check the confirmation. Disabled accounts, already linked accounts and local accounts that never had such a connection are ineligible. If a user has left, disable them in **Users** instead. If somebody is to sign in without Entra ID, [give the account a password](#without-entra-id).
4. If two administrators must agree, have the other administrator review the username, tenant and object ID under **Changes**. They see the change only if their clearance covers the clearance of the account. If nobody else has such a clearance, Gantry says `Another administrator has to approve this, and none has the clearance to see it`. Then raise the clearance of one of them first. With `GANTRY_REQUIRE_MFA`, both must have signed in with a second factor. Wait for approval. Verify the entry under **sso.link** in the audit log. Linking ends sessions and revokes any keys issued since upgrade. A conflict means the account or connection changed, or the object is already linked. Reload and verify ownership before retrying.
5. Test in a private browser profile. Check the original username, roles, clearance and history. Replace affected automation keys and update their consumers. Repeat for each active account. Gantry pauses first-time account creation until the last active retired account is linked or disabled. Linked people can sign in throughout.

**Accounts that got a password meanwhile** are in the same list, with **Has a password**. They need no review and hold nobody up. You can leave them as they are, or link them in the same way. Linking ends their password, passkeys, authenticator codes, sessions and API keys, so that Entra ID is the only way in. Gantry refuses to link the last active administrator who has an account of Gantry itself. Somebody has to be able to come in when Microsoft cannot be reached.

They do not pause the creation of accounts. **So link them before you turn on Create an account when someone first signs in**, or the person gets a second account at the first sign-in, and linking the right one answers with a conflict. If that happened, delete the second account in **Users** and link the right one. What was sent with the second account stays under its name, and that name cannot be used again.

An account that is linked to Entra ID gets no password from an administrator, also not from a form or a waiting change that is older than the link. Gantry then says `This account signs in with Entra ID, so it gets no password`.

![Selecting a retired account and its Entra object in Gantry](assets/screenshots/27-entra-migration.png)

Use the pre-upgrade backup when rolling back.

## When a link stops working

Gantry knows a person by the connection, the tenant and the object ID in Entra ID. If one of them changes, they cannot get into their account any more, and Gantry does not guess who they are. A second link never replaces one that is there. End the old one first:

| What happened | What to do |
| --- | --- |
| The person was deleted in Entra ID and made again, and has a new object ID | End the link, and link the new object ID |
| You entered the wrong person | End the link at once. Check in the audit log whether somebody signed in with the account. Then link the right person |
| The connection was removed and made again under another name | Make it again with the name from before, and the links work again. Or end and link each account |
| You moved to another tenant | End and link each account |
| The person is to sign in without Entra ID from now on | End the link, and [give the account a password](#without-entra-id) |

1. Sign in as another administrator than the person, with an account of Gantry itself if Entra ID does not work.
2. Open **System → Users**, choose the person, and choose **End link**. If two administrators must agree, the other one has to approve it.
3. They are signed out, their API keys are deleted, their share links stop working, and workflows that they made are turned off. The account keeps its name, roles and history, and has **Cannot sign in** in the list.
4. [Link it again](#move-existing-accounts) under **Single sign-on**, or give it a password.
5. Check the entry `sso.unlink` in the audit log. It names the old connection and object ID.

Do step 4 soon. As long as an active account has no sign-in, Gantry creates no new accounts at a first sign-in, so that this person does not get a second one. If the person has left, disable the account instead.

## Without Entra ID

People whose provider has no connection any more can keep their account, with its name, roles, clearance and history, and sign in with a password:

1. As a local administrator, open **System → Users**. These people have **Cannot sign in** in the list. Choose the person, and check that the account is theirs.
2. Enter a **New password**, and leave **Ask for a new password at the next sign-in** on. Save, and confirm with **Save and sign out**. If two administrators must agree, the other one has to approve it.
3. Hand the password over in person or over a way that you trust, and not by the same mail that says what it is for.
4. The person signs in, chooses a password of their own, and sets up a passkey or an authenticator code under **Account**. With `GANTRY_REQUIRE_MFA=true`, reviewers and administrators can only look until they have done so. With `GANTRY_REQUIRE_PASSKEY=true`, they need a passkey for that, and a code to add the first one: open the person in **Users** again and choose **Make a code for a passkey**. Do so after setting the password. Where two administrators must agree, a new password ends a code from before, and the code goes to the one who approves it.
5. Make new API keys where scripts need them. The old ones ended.

With the new password, the old link of the account ends. It leaves the list under **Single sign-on**, and an administrator counts among the local ones again. The audit log has `old_sign_in_ended` in the entry `user.password_change`.

If you set up Entra ID later, [link the account then](#move-existing-accounts). That ends the password again.

## Recovery and staff departures

**Keep a working local administrator.** If Entra ID cannot be reached, or the certificate of the connection has expired, nobody else can sign in, and a restart does not change that. So Gantry does not let you turn off, demote or delete the last active administrator who signs in without Entra ID, and does not link that account either: `This is the only administrator who can sign in when Entra ID fails`. Make another one first, with a password. Gantry cannot know whether somebody still has the password, so try it now and then. Inactivity and role-review jobs preserve the last active local administrator as well.

**Where [two administrators must agree](reference/console/changes.md), keep two of them.** Gantry still waits for an administrator who cannot sign in only because Entra ID fails, so one alone could not replace an expired certificate. Gantry refuses to link, turn off, demote or delete a local administrator if fewer than two would remain next to those who sign in with Entra ID. It cannot refuse when a group makes the second administrator at a sign-in, so check this yourself.

If only one can sign in and every change waits:

1. On the server, take `GANTRY_TWO_ADMINISTRATORS` out of the settings, and restart Gantry. Changes that wait are lost.
2. Sign in with the local account. Repair the connection, for example with the new certificate, and make a second administrator with a password.
3. Have the second one sign in once. Put `GANTRY_TWO_ADMINISTRATORS=true` back, and restart again.
4. Write down who did this and why. During that time, one person could change everything. The audit log has each change, with one name. If a group change would demote the only active administrator, Gantry refuses sign-in and records `last_administrator`. Restore the assignment in Entra, then create or restore a local administrator before removing it again.

Blocking someone in Entra or removing their assignment does not end their current Gantry sessions or API keys. Disable their Gantry account in **Users** as part of the same departure procedure. Check that access has ended and review any automation the account owned.

The connection accepts one pinned certificate. Expiry stops all sign-ins through that connection. Set independent calendar reminders 30, 14, 7 and 1 day before expiry. Gantry does not yet send these certificate reminders or accept overlapping pins. Keep the local administrator signed in during rotation. Activate the new certificate in Entra, save its public certificate in Gantry and test immediately in a private profile.

## What happens when memberships change

Each successful Entra sign-in replaces the account’s roles and clearance with the current group mappings, including any manual changes to those grants. With no matching groups, a missing groups claim or no remaining mappings, Gantry assigns the user role and lowest clearance. A reduction also revokes earlier sessions and API keys. Local accounts are unaffected.

When the [SAML group limit](https://learn.microsoft.com/en-us/entra/identity-platform/reference-saml-tokens) of 150 groups is exceeded, Entra can send `groups.link` instead of the list. Gantry rejects that sign-in before creating an account or changing access. Existing sessions and API keys remain unchanged. Filter the claim to include the groups Gantry needs, verify direct membership where required, then start a fresh sign-in.

## Claims

| Attribute name | Source or purpose |
| --- | --- |
| `http://schemas.microsoft.com/identity/claims/tenantid` | Required directory ID, must match the configured tenant |
| `http://schemas.microsoft.com/identity/claims/objectidentifier` | Required user object ID |
| `http://schemas.xmlsoap.org/ws/2005/05/identity/claims/name` | Account name on first sign-in. If missing, Gantry tries email. If the result is missing, exceeds 64 bytes or contains unsupported characters, Gantry uses the object ID. Later renames keep the existing account |
| `http://schemas.xmlsoap.org/ws/2005/05/identity/claims/emailaddress` | Email |
| `http://schemas.microsoft.com/identity/claims/displayname` | Display name |
| `http://schemas.microsoft.com/ws/2008/06/identity/claims/groups` | Group object IDs |
| `http://schemas.microsoft.com/claims/groups.link` | Incomplete membership list. Sign-in is refused |
| `http://schemas.microsoft.com/claims/authnmethodsreferences` | The value `http://schemas.microsoft.com/claims/multipleauthn` indicates MFA |

## Troubleshooting

Start a fresh sign-in from Gantry within ten minutes and allow the browser’s secure binding cookie. Unsolicited responses from an identity provider are refused. Check the tenant ID, exact identifier, reply URL, both signatures, certificate validity and server time. Check **System → Status → Audit log** for `auth.saml.start`, `auth.saml.callback` and `auth.saml.login`. Keep assertions and cookies out of support tickets.

| Reason | What to check |
| --- | --- |
| `certificate_validity`, `signature` | Server clock, current certificate, both signatures and RSA with SHA-256 |
| `time`, `reused`, `reused_or_expired_state` | Synchronise clocks and start again from Gantry in the same browser |
| `tenant`, `audience`, `recipient` | Tenant, identifier and reply URL including the path |
| `groups_incomplete` | Reduce the groups sent by Entra and check direct assignments |
| `migration_pending` | Review remaining active accounts from the previous provider |
| `structure`, `invalid_saml_response` | Check the application’s SAML settings and start a new request |
| `missing_relay_state` | The answer does not belong to a sign-in that began at Gantry, for example after a click on the application in Microsoft’s portal. Start on the Gantry sign-in page |
| `missing_browser_binding_cookie` | The browser did not send the cookie from the start of the sign-in. Open Gantry over HTTPS at exactly the origin of the connection, allow its cookies and start again |
| `mismatched_browser_binding_cookie` | Another sign-in began in the same browser meanwhile, for example in a second tab. Close the other tabs and start again |
| `provider_unavailable` | The connection is disabled, removed or a retired one. Check it under **System → Users → Single sign-on**, then reload the sign-in page |
| `jit_provisioning_disabled` | Nobody is linked to this Entra user, and accounts are not created at the first sign-in. [Link the existing account](#move-existing-accounts) if it is a retired one. Otherwise turn on **Create an account when someone first signs in** if everyone assigned may have an account |
| `local_account_collision_blocked` | The name belongs to another account or to a deleted one, is `admin`, or this Entra user is already linked through another connection. Gantry never joins them by name. Use the other connection, [end the link and link again](#when-a-link-stops-working), or send a different `name` claim for this person |
| `account_disabled` | The account is disabled in Gantry. Find out why, and enable it under **System → Users** only if the person may come in |
| `linked_user_missing` | The linked account was deleted in Gantry, and its name cannot be used again. If the person may still come in, give them a local account with another name, or link them to another account from a retired connection |
| `last_administrator` | The groups would take the role from the only active administrator. [Restore the assignment](#recovery-and-staff-departures) |
| `rate_limited` | More than 300 sign-ins began from one address within a minute. Wait a minute. If everyone comes through a proxy, name it in `GANTRY_TRUSTED_PROXIES` |

See [Microsoft’s SAML protocol reference](https://learn.microsoft.com/en-us/entra/identity-platform/single-sign-on-saml-protocol).
