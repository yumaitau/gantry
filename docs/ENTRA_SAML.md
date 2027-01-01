# Sign in with Microsoft Entra ID

Gantry accepts SAML 2.0 from a Microsoft Entra ID public-cloud tenant. Start on the Gantry sign-in page. Local passwords, passkeys, authenticator codes and API keys continue to work.

## Before upgrading

Verify a local administrator can sign in and keep that session open. Back up Gantry. Existing OpenID Connect, OAuth and obsolete SAML settings become inactive. An administrator can remove them after testing the replacement. Record the group mappings before you upgrade.

Gantry identifies people by the connection, tenant issuer and immutable Entra object ID. It never links by email or username. A person who already has an account under the same name cannot automatically claim it. Plan distinct names before enabling provisioning. Keep the earlier account and its audit history. If access is lost, use the local administrator and follow the [rollback instructions](admin/deployment-guide.md#update-and-go-back).

## Configure the enterprise application

1. In Gantry open **System → Users → Single sign-on → Add provider**. Enter a button name, the directory (tenant) ID as a GUID and the public HTTPS origin, for example `https://gantry.example.org`. Use the same origin in the browser.
2. In **Microsoft Entra admin center → Enterprise applications** create a non-gallery application. Assign only the users or groups who need Gantry and require assignment. Select **Single sign-on → SAML**.
3. Copy **Identifier (Entity ID)** and **Reply URL (ACS)** from Gantry into **Basic SAML Configuration**. For a connection named Agency these are `https://gantry.example.org/saml/agency` and `https://gantry.example.org/api/v4/auth/saml/acs`. The identifier is an audience, not a page. Leave request signature verification off. Gantry initiates the request over HTTP-Redirect and accepts the answer by HTTP-POST.
4. Under **SAML Certificates**, choose **Sign SAML response and assertion** and **SHA-256**. Download the active **Certificate (Base64)** and paste its public contents into Gantry. Never upload a private key. Before the certificate expires, schedule a change window to switch the active certificate and replace the pin in Gantry. You can switch off a connection after expiry. Install a valid certificate before enabling it again. Saving the connection invalidates pending sign-ins.
5. Check the claims below. If you need group mappings, send security group object IDs in the groups claim and enter those GUIDs under **Roles and clearance from groups**. Restrict groups to those assigned to the application where possible. Each Entra sign-in replaces the account’s roles and clearance with the current group mappings. This includes changes made manually to that account. Removing the last mapping returns the account to the user role and lowest clearance on its next sign-in. A reduction also revokes its earlier sessions and API keys. Local accounts are unaffected.
6. Enable **Create an account when someone first signs in** only for approved assignments. With provisioning off, only identities already linked through this connection can sign in. An unmapped new account gets the user role and lowest clearance.
7. Select **This provider always asks for a second factor** only if Conditional Access enforces MFA for every assigned user. Otherwise Gantry requires a signed multiple-authentication claim to count the session as MFA.
8. Save and obtain a second administrator’s approval when required. In a separate browser window start at Gantry, choose the new button, and verify the account, groups, roles and clearance. Test an unassigned account and confirm the local administrator still works.

## Claims

| Attribute name | Source or purpose |
| --- | --- |
| `http://schemas.microsoft.com/identity/claims/tenantid` | Required directory ID, must match the configured tenant |
| `http://schemas.microsoft.com/identity/claims/objectidentifier` | Required user object ID |
| `http://schemas.xmlsoap.org/ws/2005/05/identity/claims/name` | Account name on first sign-in. If missing, Gantry tries email. If the result is missing, exceeds 64 bytes or contains unsupported characters, Gantry uses the object ID. Later renames keep the existing account |
| `http://schemas.xmlsoap.org/ws/2005/05/identity/claims/emailaddress` | Email |
| `http://schemas.microsoft.com/identity/claims/displayname` | Display name |
| `http://schemas.microsoft.com/ws/2008/06/identity/claims/groups` | Group object IDs |
| `http://schemas.microsoft.com/claims/authnmethodsreferences` | The value `http://schemas.microsoft.com/claims/multipleauthn` indicates MFA |

## Troubleshooting

Start a fresh sign-in from Gantry within ten minutes and allow the browser’s secure binding cookie. Unsolicited responses from an identity provider are refused. Check the tenant ID, exact identifier, reply URL, both signatures, certificate validity and server time. Check **System → Status → Audit log** for `auth.saml.callback` and `auth.saml.login`. Keep assertions and cookies out of support tickets.

See [Microsoft’s SAML protocol reference](https://learn.microsoft.com/en-us/entra/identity-platform/single-sign-on-saml-protocol).
