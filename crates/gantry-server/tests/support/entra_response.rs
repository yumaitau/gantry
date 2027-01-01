//! Independent, ephemeral test issuer. Sign the intended test conditions before
//! posting them so that refusal tests exercise more than tamper detection.
use super::{entra, ACS, OBJECT, SIGNER, TENANT};
use base64::{engine::general_purpose::STANDARD, Engine as _};
use bergshamra::{keys::loader::load_pem_auto, sign, DsigContext, KeysManager};
use chrono::{Duration, Utc};

fn template(id: &str, method: &str) -> String {
    format!(
        r##"<ds:Signature xmlns:ds="http://www.w3.org/2000/09/xmldsig#"><ds:SignedInfo>
<ds:CanonicalizationMethod Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/>
<ds:SignatureMethod Algorithm="{method}"/>
<ds:Reference URI="#{id}"><ds:Transforms>
<ds:Transform Algorithm="http://www.w3.org/2000/09/xmldsig#enveloped-signature"/>
<ds:Transform Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/>
</ds:Transforms><ds:DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha256"/>
<ds:DigestValue/></ds:Reference></ds:SignedInfo><ds:SignatureValue/></ds:Signature>"##
    )
}

pub fn form(source: &str, case: &str) -> String {
    let mut fields: Vec<_> = url::form_urlencoded::parse(source.as_bytes())
        .into_owned()
        .collect();
    let message = fields
        .iter_mut()
        .find(|(name, _)| name == "SAMLResponse")
        .unwrap();
    let original = String::from_utf8(STANDARD.decode(&message.1).unwrap()).unwrap();
    let request = original
        .split_once("InResponseTo=\"")
        .unwrap()
        .1
        .split('"')
        .next()
        .unwrap();
    let mut manager = KeysManager::new();
    let other;
    let pem = if case == "other_key" {
        other = entra::signer();
        &other.1
    } else {
        &SIGNER.1
    };
    manager.add_key(load_pem_auto(pem.as_bytes(), None).unwrap());
    let context = DsigContext::new(manager);
    let id = format!("_{}", uuid::Uuid::new_v4());
    let assertion_id = format!("_{}", uuid::Uuid::new_v4());
    let method = if case == "sha1" {
        "http://www.w3.org/2000/09/xmldsig#rsa-sha1"
    } else {
        "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256"
    };
    let issuer = format!("<saml:Issuer>https://sts.windows.net/{TENANT}/</saml:Issuer>");
    let time = |minutes| {
        (Utc::now() + Duration::minutes(minutes))
            .format("%Y-%m-%dT%H:%M:%SZ")
            .to_string()
    };
    let now = time(0);
    let end = time(5);
    let valid_until = if case == "expired" {
        time(-15)
    } else {
        end.clone()
    };
    let audience = if case == "audience" {
        "https://other.example.org/"
    } else {
        "https://gantry.example.org/saml/agency"
    };
    let restriction = if case == "missing_audience" {
        String::new()
    } else {
        format!("<saml:AudienceRestriction><saml:Audience>{audience}</saml:Audience></saml:AudienceRestriction>")
    };
    let destination = format!("https://gantry.example.org{ACS}");
    let recipient = if case == "recipient" {
        "https://other.example.org/acs"
    } else {
        &destination
    };
    let inner = if case == "response_only" {
        String::new()
    } else {
        template(&assertion_id, method)
    };
    let extra = if case == "wrapped" {
        r#"<saml:Assertion ID="_extra"/>"#
    } else {
        ""
    };
    let assertion = format!(
        r#"<saml:Assertion xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="{assertion_id}" Version="2.0" IssueInstant="{now}">
{issuer}{inner}
<saml:Subject><saml:NameID>account</saml:NameID>
<saml:SubjectConfirmation Method="urn:oasis:names:tc:SAML:2.0:cm:bearer">
<saml:SubjectConfirmationData InResponseTo="{request}" NotOnOrAfter="{end}" Recipient="{recipient}">{extra}</saml:SubjectConfirmationData>
</saml:SubjectConfirmation></saml:Subject>
<saml:Conditions NotOnOrAfter="{valid_until}">{restriction}</saml:Conditions>
<saml:AuthnStatement AuthnInstant="{now}"><saml:AuthnContext>
<saml:AuthnContextClassRef>urn:oasis:names:tc:SAML:2.0:ac:classes:PasswordProtectedTransport</saml:AuthnContextClassRef>
</saml:AuthnContext></saml:AuthnStatement>
<saml:AttributeStatement>
<saml:Attribute Name="http://schemas.microsoft.com/identity/claims/tenantid"><saml:AttributeValue>{TENANT}</saml:AttributeValue></saml:Attribute>
<saml:Attribute Name="http://schemas.microsoft.com/identity/claims/objectidentifier"><saml:AttributeValue>{OBJECT}</saml:AttributeValue></saml:Attribute>
</saml:AttributeStatement></saml:Assertion>"#
    );
    let assertion = if inner.is_empty() {
        assertion
    } else {
        sign(&context, &assertion).unwrap()
    };
    let assertion = &assertion[assertion.find("<saml:Assertion").unwrap()..];
    let outer = if case == "assertion_only" {
        String::new()
    } else {
        template(&id, method)
    };
    let xml = format!(
        r#"<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="{id}" Version="2.0" IssueInstant="{now}" Destination="{destination}" InResponseTo="{request}">
{issuer}{outer}
<samlp:Status><samlp:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:Success"/></samlp:Status>
{assertion}</samlp:Response>"#
    );
    let xml = if outer.is_empty() {
        xml
    } else {
        sign(&context, &xml).unwrap()
    };
    message.1 = STANDARD.encode(xml);
    url::form_urlencoded::Serializer::new(String::new())
        .extend_pairs(fields)
        .finish()
}
