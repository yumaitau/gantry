# SAML 2.0 and Active Directory Sign-In via an OIDC Broker

Gantry authenticates enterprise users via **OpenID Connect (OIDC) Authorization Code Flow with PKCE (`S256`)** and asymmetric JWT signature verification (`RS256` to `PS512`, `ES256`/`ES384`, `EdDSA`).

Gantry does not terminate SAML 2.0 assertions or query Active Directory over LDAP directly. If your organisation uses on-premises Active Directory, AD FS, or a SAML 2.0 identity provider, put an OIDC broker in front of it. This guide covers the three standard patterns used by Australian government agencies and enterprises:

1. [Microsoft Entra ID (bridging Active Directory or SAML IdPs)](#1-microsoft-entra-id-bridging-active-directory-or-saml)
2. [Keycloak (self-hosted or air-gapped SAML and AD/LDAP broker)](#2-keycloak-self-hosted-or-air-gapped-broker)
3. [Active Directory Federation Services (AD FS)](#3-active-directory-federation-services-ad-fs)
4. [Verification and troubleshooting](#4-verification-and-troubleshooting)

## How Gantry Links Brokered Identities

Before configuring a broker, note four security invariants enforced by Gantry (`crates/gantry-server/src/enterprise_auth.rs` and `crates/gantry-server/src/routes/transfers.rs`):

- **External identity binding**: Accounts created through OIDC are bound to `(provider_id, iss, sub)`. A brokered sign-in cannot take over a pre-existing local password account such as `admin`.
- **Client secrets stay out of SQLite**: Gantry reads the OIDC client secret from an environment variable whose name starts with `GANTRY_OIDC_` (for example `GANTRY_OIDC_ENTRA_SECRET`). Only the variable name is stored in the database.
- **Role and clearance mapping**: Gantry maps groups from the ID token's configured group claim (`groups` by default) to Gantry roles (`submitter`, `approver`, `auditor`, `admin`) and classification clearances (for example `OFFICIAL`, `OFFICIAL: Sensitive`, `PROTECTED`). Removing a user from an approver or admin group takes effect at their next sign-in and revokes active sessions and API keys if privileges decrease.
- **Second factor (MFA)**: When `GANTRY_REQUIRE_MFA=true`, Gantry checks the ID token's `amr` claim for `mfa` (or `hwk`/`swk`/`fido`). If your broker enforces MFA via Conditional Access or an authentication policy but omits `amr` from ID tokens (as Microsoft Entra ID v2 does by default), tick **This provider always asks for a second factor** in Gantry's provider settings. Only enable that tick box when MFA is enforced for every user allowed to access the Gantry app registration.

## 1. Microsoft Entra ID (Bridging Active Directory or SAML)

Use this pattern when your on-premises Active Directory is synchronised to Microsoft Entra ID via **Microsoft Entra Connect** or **Entra Cloud Sync**, or when Entra ID federates to an upstream SAML 2.0 provider.

### Step 1: Register Gantry in Entra ID

1. In the Microsoft Entra admin centre, open **App registrations** and click **New registration**.
   - **Name**: `Gantry File Gateway`
   - **Supported account types**: **Accounts in this organizational directory only** (single tenant).
   - **Redirect URI** (Web): `https://<your-gantry-host>/api/v4/auth/oidc/callback`
2. Record the **Application (client) ID** and **Directory (tenant) ID**.
3. Open **Certificates & secrets**, create a new client secret, and store it in your secrets manager. Export it to Gantry as `GANTRY_OIDC_ENTRA_SECRET`.
4. Open **Token configuration** and click **Add groups claim**:
   - Select **Security groups** (covers on-premises AD security groups synced via Entra Connect).
   - Under **ID**, select **Group ID** (or **sAMAccountName** if you only use synced on-premises AD groups and prefer readable names).
5. Open **Enterprise applications** -> `Gantry File Gateway` -> **Properties**:
   - Set **Assignment required?** to **Yes**, and assign only the AD/Entra security groups permitted to use Gantry.
6. Under **Protection** -> **Conditional Access**, create a policy scoped to `Gantry File Gateway` requiring **Phishing-resistant MFA** (or your agency's approved MFA strength) for all assigned users.

### Step 2: Configure the Provider in Gantry

1. Ensure `GANTRY_OIDC_ENTRA_SECRET` is set in Gantry's environment (for example `/etc/gantry/gantry.env` or a Kubernetes Secret) and restart Gantry if newly added.
2. In Gantry, open **System -> Users -> Single sign-on** and click **Add provider** (or call `PUT /api/v4/auth/sso/providers/entra-id`).
3. Set the following fields:
   - **Name**: `Agency Entra ID`
   - **Issuer URL**: `https://login.microsoftonline.com/<tenant-id>/v2.0`
   - **Client ID**: `<application-client-id>`
   - **Client secret env var**: `GANTRY_OIDC_ENTRA_SECRET`
   - **Scopes**: `openid profile email` (do **not** add `groups` to scopes for Entra ID; Entra rejects an unknown `groups` scope and emits groups via the Token configuration claim instead).
   - **Group claim**: `groups`
   - **Create an account when someone first signs in**: enabled (or disabled if administrators pre-provision accounts).
   - **This provider always asks for a second factor**: enabled (required when `GANTRY_REQUIRE_MFA=true`, because Entra ID v2 omits `amr` from ID tokens by default; rely on the Conditional Access policy in Step 1.6).
4. Map your security group IDs (or synced `sAMAccountName` values) to Gantry roles and clearances:

```json
{
  "name": "Agency Entra ID",
  "issuer_url": "https://login.microsoftonline.com/<tenant-id>/v2.0",
  "client_id": "<application-client-id>",
  "client_secret_env": "GANTRY_OIDC_ENTRA_SECRET",
  "redirect_uri": "https://gantry.agency.gov.au/api/v4/auth/oidc/callback",
  "scopes": "openid profile email",
  "group_claim": "groups",
  "auto_provision": true,
  "provider_enforces_mfa": true,
  "role_mappings": {
    "<group-id-admins>": ["admin"],
    "<group-id-approvers>": ["approver"],
    "<group-id-auditors>": ["auditor"],
    "<group-id-users>": ["submitter"]
  },
  "clearance_mappings": {
    "<group-id-protected>": "PROTECTED",
    "<group-id-official-sensitive>": "OFFICIAL: Sensitive",
    "<group-id-users>": "OFFICIAL"
  }
}
```

## 2. Keycloak (Self-Hosted or Air-Gapped Broker)

Use Keycloak when Gantry runs in an air-gapped, sovereign, or on-premises network and needs to broker **on-premises Active Directory (LDAPS)**, an **upstream SAML 2.0 Identity Provider** (such as Shibboleth, PingFederate, Okta SAML, or Defence/government SAML gateways), or both.

```mermaid
flowchart LR
  U[Browser] --> G[Gantry OIDC PKCE]
  G <-->|OIDC + JWKS| K[Keycloak Broker]
  K <-->|LDAPS :636| AD[Active Directory]
  K <-->|SAML 2.0| SAML[Upstream SAML IdP]
```

### Step 1: Connect Keycloak to Active Directory (LDAPS)

1. In Keycloak, open your realm (for example `agency`) -> **User federation** -> **Add LDAP providers**.
2. Set **Vendor** to **Active Directory**, **Connection URL** to `ldaps://dc01.agency.internal:636`, **Edit mode** to `READ_ONLY`, and supply a read-only bind account.
3. Add a **group-ldap-mapper** pointing at your AD groups OU (for example `OU=Gantry,OU=SecurityGroups,DC=agency,DC=internal`) with **Mode** `READ_ONLY` and **Sync Registrations** off.
4. Click **Sync all users** and verify group membership appears on a test user in Keycloak.

### Step 2: Connect Keycloak to an Upstream SAML 2.0 IdP (Optional)

1. Open **Identity providers** -> **Add provider** -> **SAML v2.0**.
2. Import your upstream IdP metadata XML (or configure Single Sign-On Service URL and X.509 signing certificate manually).
3. Export Keycloak's Service Provider metadata XML and register it in your upstream SAML IdP.
4. Under **Identity providers -> <your-saml-idp> -> Mappers**, add **SAML Attribute to Group** (or **Advanced Attribute to Group**) mappers so SAML group assertions map into Keycloak groups (`gantry-admins`, `gantry-approvers`, `gantry-auditors`, `gantry-protected`, `gantry-official`).

### Step 3: Create the Gantry OIDC Client in Keycloak

1. Open **Clients** -> **Create client**:
   - **Client type**: `OpenID Connect`
   - **Client ID**: `gantry`
   - **Client authentication**: **On** (confidential client)
   - **Standard flow**: **On**; turn off Direct access grants and Implicit flow.
   - **Valid redirect URIs**: `https://<your-gantry-host>/api/v4/auth/oidc/callback`
   - **PKCE Code Challenge Method** (under **Advanced**): `S256`
2. Under **Credentials**, copy the client secret and export it to Gantry as `GANTRY_OIDC_KEYCLOAK_SECRET`.
3. Under **Client scopes** -> `gantry-dedicated` -> **Add mapper** -> **By configuration**:
   - Add a **Group Membership** mapper with **Token Claim Name** `groups`, **Full group path** **Off**, and **Add to ID token** **On**.
   - If Keycloak enforces OTP/WebAuthn MFA, add an **AMR (Authentication Methods References)** or protocol mapper emitting `mfa` in the `amr` claim of the ID token, and bind your browser flow to require a second factor for the `gantry` client.
4. Ensure Keycloak serves HTTPS with a certificate trusted by Gantry's host OS (or mounted into Gantry's CA trust store). Gantry rejects plain HTTP OIDC issuer URLs in production.

### Step 4: Configure the Provider in Gantry

- **Issuer URL**: `https://sso.agency.internal/realms/agency`
- **Client ID**: `gantry`
- **Client secret env var**: `GANTRY_OIDC_KEYCLOAK_SECRET`
- **Scopes**: `openid profile email`
- **Group claim**: `groups`
- **Role mappings**: `gantry-admins -> ["admin"]`, `gantry-approvers -> ["approver"]`, `gantry-auditors -> ["auditor"]`, `gantry-users -> ["submitter"]`
- **Clearance mappings**: `gantry-protected -> "PROTECTED"`, `gantry-official-sensitive -> "OFFICIAL: Sensitive"`, `gantry-users -> "OFFICIAL"`

## 3. Active Directory Federation Services (AD FS)

On Windows Server 2019 or 2022, AD FS natively speaks OIDC and bridges Active Directory directly without an extra service:

1. Open **AD FS Management** -> **Application Groups** -> **Add Application Group**.
2. Choose **Server application accessing a web API** and name it `Gantry`.
3. Set the Redirect URI to `https://<your-gantry-host>/api/v4/auth/oidc/callback`, copy the generated Client ID and Client Secret (`GANTRY_OIDC_ADFS_SECRET`).
4. In the Web API Issuance Transform Rules, add a rule mapping AD Security Group SIDs or group names to an outgoing `groups` claim in the ID token, and enforce MFA in the Access Control Policy for this application group.
5. Configure Gantry with **Issuer URL** `https://adfs.agency.internal/adfs`, **Client ID**, **Client secret env var** `GANTRY_OIDC_ADFS_SECRET`, and your `role_mappings` / `clearance_mappings`.

## 4. Verification and Troubleshooting

After configuring any broker, verify all five checks before letting staff use it:

1. **Automated OIDC code-path test (repository CI)**: Run `cargo test -p gantry-server --test oidc_sso_e2e` to confirm PKCE `S256`, JWKS verification, nonce validation, group-to-role mapping, clearance mapping, MFA `amr` enforcement, and local-account collision protection.
2. **Sign-in flow**: Sign out of Gantry, click **Continue with <Provider Name>**, complete broker sign-in and MFA, and confirm you land in the Gantry console with the expected roles and clearance shown under **Account**.
3. **Audit trail**: Open **System -> Status -> Audit log** and confirm both `auth.oidc.authorize` and `auth.oidc.callback` entries were recorded with `status=success`.
4. **Privilege downgrade test**: Remove a test user from the approver group in AD/Entra/Keycloak, have them sign in again, and confirm the `approver` role disappears immediately and prior API keys are revoked.
5. **Local break-glass check**: Confirm at least two local break-glass administrator accounts (with passkeys or TOTP recovery codes stored in a safe) can still sign in if the OIDC broker is unreachable.

### Common Failure Modes

| Symptom | Cause | Fix |
| :--- | :--- | :--- |
| Error logged under `auth.oidc.authorize` | Gantry cannot reach `/.well-known/openid-configuration` or rejects an untrusted TLS CA | Check outbound firewall rules and add your internal CA certificate to the container or host trust store. |
| Entra ID returns `AADSTS70011: The provided value for the input parameter 'scope' is not valid` | `groups` was added to OIDC scopes | Set scopes to `openid profile email` and emit groups via Entra ID Token configuration instead. |
| User signs in with no approver/admin permissions | Group claim name or group values do not match `role_mappings` | Inspect the ID token's `groups` claim (Entra sends GUIDs by default unless configured for `sAMAccountName`). |
| Sign-in succeeds, then approver actions prompt for MFA | `GANTRY_REQUIRE_MFA=true` is set and the broker's ID token lacks `amr: ["mfa"]` | Emit `amr` from Keycloak/AD FS, or enforce Conditional Access MFA in Entra ID and tick **This provider always asks for a second factor**. |
| Callback rejected for an existing local username | Broker user's username collides with a local password account (such as `admin`) | Expected safety control; brokered users cannot take over local accounts. Use a distinct corporate username or UPN. |
