//! What a certificate says about its owner, and whether somebody vouches for that.

use base64::engine::general_purpose::STANDARD;
use base64::Engine as _;
use chrono::{DateTime, NaiveDate, Utc};
use rustls_pki_types::pem::PemObject;
use rustls_pki_types::{CertificateDer, UnixTime};
use serde::Serialize;
use sha2::{Digest, Sha256};
use webpki::{
    EndEntityCert, Error, ExtendedKeyUsageValidator, KeyPurposeIdIter, KeyUsage,
    RequiredEkuNotFoundContext,
};

use super::tlv::{self, Tlv, Values};
use crate::without_invisible_characters;

const COMMON_NAME: &[u8] = &[0x55, 4, 3];
const ORGANISATION: &[u8] = &[0x55, 4, 10];
const KEY_IDENTIFIER: &[u8] = &[0x55, 0x1D, 14];
const KEY_USAGE: &[u8] = &[0x55, 0x1D, 15];
const OTHER_NAMES: &[u8] = &[0x55, 0x1D, 17];
const LIMITS: &[u8] = &[0x55, 0x1D, 19];
const RSA: &[u8] = &[0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 1, 1, 1];
/// The first of `PURPOSES`, as a certificate has it
const MAIL: &[u8] = &[0x2B, 6, 1, 5, 5, 7, 3, 4];
const LONGEST_NAME: usize = 200;
const MOST_EMAILS: usize = 10;
const MOST_TRUSTED: usize = 100;
/// In one signature
const MOST_CERTIFICATES: usize = 20;
/// What a certificate that signs files or mails is for: mails, documents (by RFC 9336, Microsoft, and
/// Adobe), people who sign in, and everything.
const PURPOSES: &[&[usize]] = &[
    &[1, 3, 6, 1, 5, 5, 7, 3, 4],
    &[1, 3, 6, 1, 5, 5, 7, 3, 36],
    &[1, 3, 6, 1, 4, 1, 311, 10, 3, 12],
    &[1, 2, 840, 113583, 1, 1, 5],
    &[1, 3, 6, 1, 5, 5, 7, 3, 2],
    &[2, 5, 29, 37, 0],
];

pub struct Certificate<'a> {
    pub der: &'a [u8],
    pub serial: &'a [u8],
    /// As it stands in the certificate, to compare it
    pub issuer: Tlv<'a>,
    subject: Tlv<'a>,
    validity: Option<(DateTime<Utc>, DateTime<Utc>)>,
    key: Tlv<'a>,
    extensions: Vec<(&'a [u8], &'a [u8])>,
}

impl<'a> Certificate<'a> {
    pub fn read(der: &'a [u8]) -> Option<Self> {
        let whole = tlv::one(der).filter(|value| value.tag == tlv::SEQUENCE)?;
        let mut parts = whole.first(tlv::SEQUENCE)?.values();
        parts.take_if(tlv::PART_0);
        let serial = parts.take_if(tlv::INTEGER)?.value;
        parts.take_if(tlv::SEQUENCE)?;
        let issuer = parts.take_if(tlv::SEQUENCE)?;
        let mut times = parts.take_if(tlv::SEQUENCE)?.values();
        let validity = times.next().zip(times.next());
        let validity = validity.and_then(|(from, to)| Some((time(&from)?, time(&to)?)));
        let subject = parts.take_if(tlv::SEQUENCE)?;
        let key = parts.take_if(tlv::SEQUENCE)?;
        let extensions = parts.find(|part| part.tag == tlv::PART_3);
        let extensions = extensions.and_then(|part| part.first(tlv::SEQUENCE));
        let extensions = extensions.into_iter().flat_map(|all| all.values());
        let extensions = extensions.filter_map(|extension| {
            let name = extension.first(tlv::OID)?.value;
            let value = extension.values().find(|v| v.tag == tlv::OCTET_STRING)?;
            Some((name, value.value))
        });
        Some(Self {
            der: whole.whole,
            serial,
            issuer,
            subject,
            validity,
            key,
            extensions: extensions.collect(),
        })
    }

    fn extension(&self, name: &[u8]) -> Option<Tlv<'a>> {
        let mut extensions = self.extensions.iter();
        let (_, value) = extensions.find(|(found, _)| *found == name)?;
        tlv::one(value)
    }

    pub fn key_identifier(&self) -> Option<&'a [u8]> {
        self.extension(KEY_IDENTIFIER).map(|value| value.value)
    }

    /// The person, and the organisation if there is one.
    pub fn owner(&self) -> String {
        described(&self.subject)
    }

    pub fn issuer_name(&self) -> String {
        described(&self.issuer)
    }

    /// The mail addresses that the authority vouches for. One that is only in the name of the owner does not
    /// count: an authority that may make certificates for one organisation could write any there.
    pub fn emails(&self) -> Vec<String> {
        let others = self.extension(OTHER_NAMES).into_iter();
        // An address has the number 1 among the kinds of names.
        let others = others
            .flat_map(|names| names.values())
            .filter(|name| name.tag == 0x81);
        let mut emails: Vec<String> = others
            .map(|name| shown(&String::from_utf8_lossy(name.value)))
            .filter(|email| !email.is_empty())
            .collect();
        emails.sort();
        emails.dedup();
        emails.truncate(MOST_EMAILS);
        emails
    }

    /// How long the key is, if it is one of RSA.
    pub fn rsa_bits(&self) -> Option<usize> {
        let mut parts = self.key.values();
        parts
            .next()?
            .first(tlv::OID)
            .filter(|name| name.value == RSA)?;
        let key = parts.take_if(tlv::BIT_STRING)?.value.get(1..)?;
        let modulus = tlv::one(key)?.first(tlv::INTEGER)?.value;
        let zeros = modulus.iter().take_while(|byte| **byte == 0).count();
        let digits = modulus.get(zeros..)?;
        Some(digits.len() * 8 - digits.first()?.leading_zeros() as usize)
    }

    /// Whether it may vouch for other certificates.
    fn is_authority(&self) -> bool {
        let limits = self.extension(LIMITS).map(|limits| limits.values().next());
        limits
            .flatten()
            .is_some_and(|is_one| is_one.tag == 1 && is_one.value.iter().any(|byte| *byte != 0))
    }

    fn may_sign(&self) -> bool {
        // The first byte says how many bits at the end are none. Then come signatures of all kinds,
        // and those that nobody can deny.
        let usage = self.extension(KEY_USAGE);
        usage.is_none_or(|usage| usage.value.get(1).is_some_and(|bits| bits & 0xC0 != 0))
    }
}

fn names_in(name: &Tlv, kind: &[u8]) -> Vec<String> {
    let parts = name.values().flat_map(|set| set.values());
    let found = parts.filter_map(|part| {
        let mut values = part.values();
        values.take_if(tlv::OID).filter(|name| name.value == kind)?;
        Some(shown(&text(&values.next()?)))
    });
    found.collect()
}

fn described(name: &Tlv) -> String {
    let first = |kind| names_in(name, kind).into_iter().find(|n| !n.is_empty());
    match (first(COMMON_NAME), first(ORGANISATION)) {
        (Some(person), Some(organisation)) if person != organisation => {
            format!("{person} ({organisation})")
        }
        (Some(name), _) | (None, Some(name)) => name,
        (None, None) => "Somebody without a name".to_string(),
    }
}

fn text(value: &Tlv) -> String {
    match value.tag {
        // Two bytes for each letter
        0x1E => {
            let (letters, _) = value.value.as_chunks::<2>();
            let letters = letters.iter().map(|pair| u16::from_be_bytes(*pair));
            String::from_utf16_lossy(&letters.collect::<Vec<u16>>())
        }
        0x14 => value.value.iter().map(|byte| char::from(*byte)).collect(),
        _ => String::from_utf8_lossy(value.value).into_owned(),
    }
}

/// A name that somebody else wrote, fit to be shown: on one line, not too long, and without letters
/// that turn text around.
fn shown(name: &str) -> String {
    let plain = without_invisible_characters(name);
    let plain = plain.as_deref().unwrap_or(name);
    let plain: String = plain.chars().filter(|c| !c.is_control()).collect();
    plain.trim().chars().take(LONGEST_NAME).collect()
}

/// `261227103000Z` or `20261227103000Z`
pub fn time(value: &Tlv) -> Option<DateTime<Utc>> {
    let digits = std::str::from_utf8(value.value).ok()?.strip_suffix('Z')?;
    let digits = match value.tag {
        tlv::UTC_TIME if digits < "50" => format!("20{digits}"),
        tlv::UTC_TIME => format!("19{digits}"),
        tlv::GENERALIZED_TIME => digits.split('.').next()?.to_string(),
        _ => return None,
    };
    let number = |from: usize, to: usize| digits.get(from..to)?.parse::<u32>().ok();
    let year = i32::try_from(number(0, 4)?).ok()?;
    let day = NaiveDate::from_ymd_opt(year, number(4, 6)?, number(6, 8)?)?;
    let seconds = number(12, 14).unwrap_or(0);
    let at = day.and_hms_opt(number(8, 10)?, number(10, 12)?, seconds)?;
    Some(at.and_utc())
}

/// A certificate that a transfer policy trusts.
#[derive(Debug, Clone, Serialize)]
pub struct TrustedSigner {
    pub name: String,
    pub issuer: String,
    /// Whether everybody is trusted whose certificate comes from it, and not only its owner
    pub is_authority: bool,
    pub good_until: Option<DateTime<Utc>>,
    pub sha256: String,
    pub pem: String,
}

fn in_pem(der: &[u8]) -> String {
    let text = STANDARD.encode(der);
    // Base64 is ASCII.
    let lines = text.as_bytes().chunks(64).map(String::from_utf8_lossy);
    let lines: Vec<_> = lines.collect();
    format!(
        "-----BEGIN CERTIFICATE-----\n{}\n-----END CERTIFICATE-----",
        lines.join("\n")
    )
}

/// Certificates that vouch for signers: those of authorities, or of the signers themselves.
#[derive(Debug, Default, Clone)]
pub struct Trusted(Vec<CertificateDer<'static>>);

impl Trusted {
    /// Read them from PEM text. An error says what is wrong with it.
    pub fn read(pem: &str) -> Result<Self, String> {
        if pem.trim().is_empty() {
            return Ok(Self::default());
        }
        let found: Result<Vec<_>, _> = CertificateDer::pem_slice_iter(pem.as_bytes()).collect();
        let found = found.map_err(|_| "This is no certificate in PEM format".to_string())?;
        if found.is_empty() {
            return Err(
                "There is no certificate in it. One starts with -----BEGIN CERTIFICATE-----"
                    .to_string(),
            );
        }
        if found.len() > MOST_TRUSTED {
            return Err(format!("A policy can trust {MOST_TRUSTED} certificates"));
        }
        for (n, der) in found.iter().enumerate() {
            let is_good = Certificate::read(der).is_some_and(|c| c.der.len() == der.len())
                && webpki::anchor_from_trusted_cert(der).is_ok();
            if !is_good {
                return Err(format!("Certificate {} cannot be read", n + 1));
            }
        }
        Ok(Self(found))
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// Each of them, as people can read it.
    pub fn described(&self) -> Vec<TrustedSigner> {
        let described = |der: &CertificateDer| {
            let certificate = Certificate::read(der)?;
            Some(TrustedSigner {
                name: certificate.owner(),
                issuer: certificate.issuer_name(),
                is_authority: certificate.is_authority(),
                good_until: certificate.validity.map(|(_, to)| to),
                sha256: hex::encode(Sha256::digest(der)),
                pem: in_pem(der),
            })
        };
        self.0.iter().filter_map(described).collect()
    }

    /// Say why `certificate` cannot be relied on, if that is so. `others` came with it, and can lead to
    /// one of these.
    pub fn problem_with(
        &self,
        certificate: &Certificate,
        others: &[&[u8]],
        now: DateTime<Utc>,
    ) -> Option<String> {
        if self.0.is_empty() {
            return Some("The policy names nobody whose signatures it trusts".to_string());
        }
        if !certificate.may_sign() {
            return Some("The certificate is not made for signatures".to_string());
        }
        let day = |at: &DateTime<Utc>| at.format("%-d %B %Y").to_string();
        if let Some((from, to)) = &certificate.validity {
            if now > *to {
                return Some(format!("The certificate was good until {}", day(to)));
            }
            if now < *from {
                return Some(format!("The certificate is good only from {}", day(from)));
            }
        }
        if self.0.iter().any(|known| known.as_ref() == certificate.der) {
            return match certificate.validity {
                Some(_) => None,
                None => Some("The certificate does not say how long it is good".to_string()),
            };
        }
        let failed = |why: Error| match why {
            Error::UnknownIssuer | Error::CaUsedAsEndEntity => {
                "No certificate that the policy trusts vouches for the signer".to_string()
            }
            Error::CertExpired { .. } => {
                "A certificate that vouches for the signer is too old".to_string()
            }
            Error::RequiredEkuNotFoundContext(_) => {
                "The certificate is not made for signatures".to_string()
            }
            other => format!("The certificate cannot be relied on: {other}"),
        };
        self.verify(certificate, others, now).err().map(failed)
    }

    fn verify(
        &self,
        certificate: &Certificate,
        others: &[&[u8]],
        now: DateTime<Utc>,
    ) -> Result<(), Error> {
        // The check takes any of these for an authority. The owner of a certificate for one person could
        // make others with it.
        let is_authority = |der: &&CertificateDer| {
            let certificate = Certificate::read(der).filter(Certificate::is_authority);
            // It does not look at how long that one is good either.
            let validity = certificate.and_then(|certificate| certificate.validity);
            validity.is_some_and(|(from, to)| from <= now && now <= to)
        };
        let anchors = self.0.iter().filter(is_authority);
        let anchors = anchors.map(webpki::anchor_from_trusted_cert);
        let anchors = anchors.collect::<Result<Vec<_>, _>>()?;
        let others: Vec<CertificateDer> = others.iter().map(|der| (*der).into()).collect();
        let der = CertificateDer::from(certificate.der);
        let seconds = u64::try_from(now.timestamp()).unwrap_or(0);
        EndEntityCert::try_from(&der)?.verify_for_usage(
            webpki::ALL_VERIFICATION_ALGS,
            &anchors,
            &others,
            UnixTime::since_unix_epoch(std::time::Duration::from_secs(seconds)),
            ForSigning,
            None,
            None,
        )?;
        Ok(())
    }
}

struct ForSigning;

impl ExtendedKeyUsageValidator for ForSigning {
    fn validate(&self, purposes: KeyPurposeIdIter<'_, '_>) -> Result<(), Error> {
        let mut present = Vec::new();
        for purpose in purposes {
            present.push(purpose?.to_decoded_oid());
        }
        let is_for_signing = |purpose: &Vec<usize>| PURPOSES.contains(&purpose.as_slice());
        if present.is_empty() || present.iter().any(is_for_signing) {
            return Ok(());
        }
        Err(Error::RequiredEkuNotFoundContext(
            RequiredEkuNotFoundContext {
                required: KeyUsage::required(MAIL),
                present,
            },
        ))
    }
}

/// The certificates in the list of a signature.
pub fn certificates_in(list: Values<'_>) -> Vec<&[u8]> {
    list.filter(|value| value.tag == tlv::SEQUENCE)
        .take(MOST_CERTIFICATES)
        .map(|value| value.whole)
        .collect()
}
