//! Direct, SP-initiated SAML for Microsoft Entra ID in the public cloud.
use std::sync::{LazyLock, Mutex};
use std::time::SystemTime;

use anyhow::{ensure, Context, Result};
use base64::{engine::general_purpose::STANDARD, Engine as _};
use gantry_models::SsoProviderConfig;
use saml_rs::{
    AssertionSignaturePolicy, AudienceValidationPolicy, EndpointUrl, EntityId, IdpDescriptor,
    InMemoryReplayCache, Inbound, MetadataTrustPolicy, PendingAuthnRequest, RelayState,
    ResponseSignaturePolicy, SamlError, ServiceProvider, SpValidationPolicy, SsoResponse,
    SsoSession, XmlSignatureProfile,
};
use uuid::Uuid;
use x509_cert::der::Decode as _;

pub const KIND: &str = "entra_saml";
const TENANT: &str = "http://schemas.microsoft.com/identity/claims/tenantid";
const OBJECT: &str = "http://schemas.microsoft.com/identity/claims/objectidentifier";
const GROUPS_LINK: &str = "http://schemas.microsoft.com/claims/groups.link";
const GROUPS: &str = "http://schemas.microsoft.com/ws/2008/06/identity/claims/groups";
const NAME: &str = "http://schemas.xmlsoap.org/ws/2005/05/identity/claims/name";
const EMAIL: &str = "http://schemas.xmlsoap.org/ws/2005/05/identity/claims/emailaddress";
const DISPLAY: &str = "http://schemas.microsoft.com/identity/claims/displayname";
const METHODS: &str = "http://schemas.microsoft.com/claims/authnmethodsreferences";

#[derive(Debug, thiserror::Error)]
enum Refusal {
    #[error("The SAML signing certificate is outside its validity period")]
    Certificate,
    #[error("Incomplete group membership")]
    Groups,
    #[error("Wrong tenant")]
    Tenant,
}

/// Never copy a library error, XML or claim value to an audit event.
pub fn refusal_code(error: &anyhow::Error) -> &'static str {
    if let Some(reason) = error.downcast_ref::<Refusal>() {
        return match reason {
            Refusal::Certificate => "certificate_validity",
            Refusal::Groups => "groups_incomplete",
            Refusal::Tenant => "tenant",
        };
    }
    use SamlError::*;
    match error.downcast_ref::<SamlError>() {
        Some(
            SignatureMissing
            | AssertionSignatureRequired
            | SignatureVerification { .. }
            | AlgorithmUnsupported
            | SignedReferenceMismatch
            | ReferenceResolution { .. }
            | NoTrustedCertificate
            | Crypto { .. },
        ) => "signature",
        Some(
            TimeWindowInvalid { .. }
            | SubjectConfirmationInvalid {
                reason: saml_rs::SubjectConfirmationReason::TimeWindowInvalid,
                ..
            },
        ) => "time",
        Some(IssuerMismatch { .. }) => "tenant",
        Some(AudienceMismatch { .. }) => "audience",
        Some(SubjectConfirmationInvalid { .. } | DestinationMismatch { .. }) => "recipient",
        Some(ReplayDetected { .. }) => "reused",
        Some(PotentialWrappingAttack) => "structure",
        _ => "invalid_saml_response",
    }
}

pub struct Entra {
    sp: ServiceProvider,
    idp: IdpDescriptor,
    acs: EndpointUrl,
    tenant: Uuid,
}

pub struct Identity {
    pub subject: String,
    pub username: String,
    pub display_name: String,
    pub email: String,
    pub groups: Vec<String>,
    pub issuer: String,
    pub second_factor: bool,
}

fn guid(value: &str) -> Result<Uuid> {
    let id = Uuid::parse_str(value)?;
    ensure!(
        !id.is_nil() && id.to_string().eq_ignore_ascii_case(value),
        "Expected a non-zero GUID"
    );
    Ok(id)
}

impl Entra {
    pub fn new(p: &SsoProviderConfig) -> Result<Self> {
        ensure!(p.enabled, "This connection is disabled");
        Self::from_settings(p, SystemTime::now())
    }

    pub fn validate_settings(p: &SsoProviderConfig) -> Result<()> {
        Self::from_settings(p, SystemTime::now()).map(|_| ())
    }

    fn from_settings(p: &SsoProviderConfig, now: SystemTime) -> Result<Self> {
        ensure!(p.kind == KIND, "Only Microsoft Entra ID SAML is supported");
        let tenant = guid(&p.tenant_id)
            .context("Enter the Microsoft Entra directory (tenant) ID as a GUID")?;
        let origin =
            url::Url::parse(&p.origin).context("Enter the public HTTPS origin of Gantry")?;
        ensure!(
            origin.scheme() == "https" && origin.origin().ascii_serialization() == p.origin,
            "Use the public HTTPS origin, without a path, query or credentials"
        );
        let acs = EndpointUrl::try_new(format!("{}/api/v4/auth/saml/acs", p.origin))?;
        let mut policy = SpValidationPolicy::default();
        policy.xml_signatures = XmlSignatureProfile::StrictRsaSha2;
        policy.audience = AudienceValidationPolicy::RequireRestriction;
        policy.assertion_signatures = AssertionSignaturePolicy::RequireSigned;
        policy.response_signatures = ResponseSignaturePolicy::RequireSigned;
        let sp = ServiceProvider::builder(format!("{}/saml/{}", p.origin, p.id))
            .acs_post(format!("{}/api/v4/auth/saml/acs", p.origin))
            .validation(policy)
            .build()?;

        // Only the administrator's pinned public certificate is trusted. Construct
        // metadata locally from a parsed GUID and canonical base64 DER. No remote
        // metadata, configurable login URL, or certificate from the response.
        let pem = p.signing_certificate.trim();
        ensure!(pem.len() <= 32768, "Signing certificate is too large");
        let body = pem
            .strip_prefix("-----BEGIN CERTIFICATE-----")
            .and_then(|s| s.strip_suffix("-----END CERTIFICATE-----"))
            .unwrap_or(pem);
        let der = STANDARD
            .decode(body.split_ascii_whitespace().collect::<String>())
            .context("Enter one Base64 SAML signing certificate")?;
        let cert =
            x509_cert::Certificate::from_der(&der).context("Invalid SAML signing certificate")?;
        let validity = cert.tbs_certificate().validity();
        // An expired certificate must not prevent an administrator from switching off SSO.
        ensure!(
            !p.enabled
                || (validity.not_before.to_system_time() <= now
                    && now < validity.not_after.to_system_time()),
            Refusal::Certificate
        );
        let issuer = format!("https://sts.windows.net/{tenant}/");
        let certificate = STANDARD.encode(der);
        let metadata = format!(
            r#"<EntityDescriptor xmlns="urn:oasis:names:tc:SAML:2.0:metadata" entityID="{issuer}">
            <IDPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol">
              <KeyDescriptor use="signing"><KeyInfo xmlns="http://www.w3.org/2000/09/xmldsig#"><X509Data>
                <X509Certificate>{certificate}</X509Certificate>
              </X509Data></KeyInfo></KeyDescriptor>
              <SingleSignOnService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect" Location="https://login.microsoftonline.com/{tenant}/saml2"/>
            </IDPSSODescriptor></EntityDescriptor>"#
        );
        let idp = IdpDescriptor::from_metadata_xml(
            EntityId::try_new(issuer)?,
            &metadata,
            MetadataTrustPolicy::Unverified,
        )?;
        Ok(Self {
            sp,
            idp,
            acs,
            tenant,
        })
    }

    pub fn binding(&self, object_id: &str) -> Result<(String, String)> {
        Ok((
            format!("https://sts.windows.net/{}/", self.tenant),
            format!("entra-saml:{}", guid(object_id)?),
        ))
    }

    pub fn begin(&self, relay: &str) -> Result<(String, String)> {
        let start = self
            .sp
            .identity_provider(&self.idp)
            .login()
            .relay_state(RelayState::try_new(relay)?)
            .redirect()?;
        Ok((
            start.outbound.redirect_url()?.to_owned(),
            serde_json::to_string(&start.pending.snapshot())?,
        ))
    }

    pub fn finish(&self, pending: &str, form: Inbound<SsoResponse>) -> Result<Identity> {
        // The database has already atomically consumed this browser's request.
        // Also reject duplicate response and assertion IDs across requests.
        static SEEN: LazyLock<Mutex<InMemoryReplayCache>> =
            LazyLock::new(|| Mutex::new(InMemoryReplayCache::new().with_max_entries(50_000)));
        let pending = PendingAuthnRequest::from_snapshot(serde_json::from_str(pending)?)?;
        let mut cache = SEEN
            .lock()
            .map_err(|_| anyhow::anyhow!("Replay cache unavailable"))?;
        let session = self
            .sp
            .identity_provider(&self.idp)
            .finish_login(&pending)
            .recipient_endpoint(self.acs.clone())
            .inbound(form, &mut *cache)?;
        drop(cache);
        self.identity(&session)
    }

    fn identity(&self, session: &SsoSession) -> Result<Identity> {
        ensure!(
            !session.has_incomplete_attribute_statement() && !session.is_one_time_use(),
            "Unusable attributes"
        );
        // Entra can replace the group list with a link. Never treat that as
        // loss of membership, or follow a URL supplied in an assertion.
        ensure!(
            !session
                .attributes()
                .iter()
                .any(|a| a.name().trim() == GROUPS_LINK),
            Refusal::Groups
        );
        let values = |name: &str| -> Result<Vec<&str>> {
            let mut attrs = session.attributes().iter().filter(|a| a.name() == name);
            let first = attrs.next();
            ensure!(attrs.next().is_none(), "Duplicate claim");
            Ok(first
                .map(|a| a.text_values())
                .transpose()?
                .unwrap_or_default())
        };
        let single = |name: &str| -> Result<&str> {
            let items = values(name)?;
            ensure!(items.len() <= 1, "Ambiguous claim");
            Ok(items.first().copied().unwrap_or_default().trim())
        };
        ensure!(guid(single(TENANT)?)? == self.tenant, Refusal::Tenant);
        let object = guid(single(OBJECT)?)?;
        let email = single(EMAIL)?.to_owned();
        let name = single(NAME)?;
        let login = if name.is_empty() {
            email.as_str()
        } else {
            name
        };
        // Guest UPNs may contain '#'. The account name is only a suggestion for
        // provisioning. An existing link always resolves by issuer and object ID.
        let username = if !login.is_empty()
            && login.len() <= 64
            && login
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"._-@".contains(&b))
        {
            login.to_ascii_lowercase()
        } else {
            object.to_string()
        };
        let display = single(DISPLAY)?;
        let display_name = if display.is_empty() {
            &username
        } else {
            display
        }
        .to_string();
        let groups = values(GROUPS)?
            .into_iter()
            .map(|id| guid(id).map(|g| g.to_string()))
            .collect::<Result<_>>()?;
        let second_factor =
            values(METHODS)?.contains(&"http://schemas.microsoft.com/claims/multipleauthn");
        Ok(Identity {
            issuer: format!("https://sts.windows.net/{}/", self.tenant),
            subject: format!("entra-saml:{object}"),
            username,
            display_name,
            email,
            groups,
            second_factor,
        })
    }
}

#[cfg(test)]
#[path = "../tests/support/entra.rs"]
mod fixture;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_connection_can_be_switched_off_after_its_certificate_expires() {
        let mut provider: SsoProviderConfig = serde_json::from_value(serde_json::json!({
            "id": "agency", "name": "Agency", "kind": KIND, "enabled": true,
            "tenant_id": fixture::TENANT, "origin": "https://gantry.example.org",
            "signing_certificate": fixture::SIGNER.0,
        }))
        .unwrap();
        let later = SystemTime::now() + std::time::Duration::from_secs(7 * 86400);
        assert!(Entra::new(&provider).is_ok());
        let error = Entra::from_settings(&provider, later).err().unwrap();
        assert_eq!(refusal_code(&error), "certificate_validity");
        provider.enabled = false;
        assert!(Entra::from_settings(&provider, later).is_ok());
        assert!(Entra::new(&provider).is_err());
        provider.enabled = true;
        assert!(Entra::from_settings(&provider, later).is_err());
    }
}
