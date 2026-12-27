//! Signatures in the Cryptographic Message Syntax (RFC 5652), which PDF files and mails have.

use std::cell::OnceCell;

use chrono::{DateTime, Utc};
use gantry_models::SignatureState;
use rustls_pki_types::{alg_id, AlgorithmIdentifier, CertificateDer};
use sha2::{Digest, Sha256, Sha384, Sha512};
use webpki::{EndEntityCert, Error};

use super::certificate::{certificates_in, time, Certificate};
use super::tlv::{self, Tlv};

const SIGNED_DATA: &[u8] = &[0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 1, 7, 2];
const CONTENT_TYPE: &[u8] = &[0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 1, 9, 3];
const MESSAGE_DIGEST: &[u8] = &[0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 1, 9, 4];
const SIGNING_TIME: &[u8] = &[0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 1, 9, 5];
/// All methods with RSA start with this. The last number says which one it is.
const RSA: &[u8] = &[0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 1, 1];
const ELLIPTIC_CURVES: &[u8] = &[0x2A, 0x86, 0x48, 0xCE, 0x3D];
const ED25519: &[u8] = &[0x2B, 0x65, 0x70];
const SHA1: &[u8] = &[0x2B, 0x0E, 3, 2, 0x1A];
const MD5: &[u8] = &[0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 2, 5];
const SHA2: &[u8] = &[0x60, 0x86, 0x48, 1, 0x65, 3, 4, 2];
const MOST_SIGNERS: usize = 10;

const OLD: &str = "It was made with an old method that can be forged";
const UNKNOWN: &str = "Gantry does not know the method it was made with";
const UNCLEAR: &str = "It does not say clearly what was signed";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Hash {
    Sha256,
    Sha384,
    Sha512,
}

impl Hash {
    fn named(name: &[u8]) -> Result<Self, &'static str> {
        match (name, name.strip_prefix(SHA2)) {
            (SHA1 | MD5, _) => Err(OLD),
            (_, Some([1])) => Ok(Hash::Sha256),
            (_, Some([2])) => Ok(Hash::Sha384),
            (_, Some([3])) => Ok(Hash::Sha512),
            _ => Err(UNKNOWN),
        }
    }

    fn length(self) -> u8 {
        [32, 48, 64][self as usize]
    }
}

/// What was signed. Its hashes are made once, however many people signed it.
struct Content<'p> {
    pieces: &'p [&'p [u8]],
    hashes: [OnceCell<Vec<u8>>; 3],
}

impl Content<'_> {
    fn hash(&self, hash: Hash) -> &[u8] {
        fn of<D: Digest>(pieces: &[&[u8]]) -> Vec<u8> {
            let mut hash = D::new();
            pieces.iter().for_each(|piece| hash.update(piece));
            hash.finalize().to_vec()
        }
        self.hashes[hash as usize].get_or_init(|| match hash {
            Hash::Sha256 => of::<Sha256>(self.pieces),
            Hash::Sha384 => of::<Sha384>(self.pieces),
            Hash::Sha512 => of::<Sha512>(self.pieces),
        })
    }
}

struct Signer<'a> {
    /// The certificate by its issuer and number, or by the number of its key
    issuer: Option<(Tlv<'a>, &'a [u8])>,
    key_identifier: Option<&'a [u8]>,
    digest: &'a [u8],
    attributes: Option<Tlv<'a>>,
    method: &'a [u8],
    parameters: Option<Tlv<'a>>,
    signature: Vec<u8>,
}

pub struct Signed<'a> {
    content_type: &'a [u8],
    /// `None` if the signature stands next to what was signed
    pub content: Option<Vec<u8>>,
    pub certificates: Vec<&'a [u8]>,
    signers: Vec<Signer<'a>>,
}

/// What came out for one signer.
pub struct Checked<'a> {
    pub certificate: Option<Certificate<'a>>,
    pub signed_at: Option<DateTime<Utc>>,
    pub state: SignatureState,
    /// Why it was not checked
    pub problem: Option<&'static str>,
}

impl<'a> Signed<'a> {
    /// `None` if this is no signature, or if something other than zeros follows it.
    pub fn read(bytes: &'a [u8]) -> Option<Self> {
        let whole = tlv::one(bytes)?;
        if bytes[whole.whole.len()..].iter().any(|byte| *byte != 0) {
            return None;
        }
        let mut outer = whole.values();
        outer
            .take_if(tlv::OID)
            .filter(|kind| kind.value == SIGNED_DATA)?;
        let data = outer.take_if(tlv::PART_0)?.first(tlv::SEQUENCE)?;
        let mut parts = data.values();
        parts.take_if(tlv::INTEGER)?;
        parts.take_if(tlv::SET)?;
        let mut content = parts.take_if(tlv::SEQUENCE)?.values();
        let content_type = content.take_if(tlv::OID)?.value;
        let content = content.take_if(tlv::PART_0);
        let content = content.and_then(|part| part.values().next());
        let certificates = parts.take_if(tlv::PART_0);
        // Lists of certificates that were taken back
        parts.take_if(tlv::PART_1);
        let signers = parts.take_if(tlv::SET)?.values().take(MOST_SIGNERS);
        Some(Self {
            content_type,
            content: content.map(|content| content.octets()),
            certificates: certificates.map_or(Vec::new(), |list| certificates_in(list.values())),
            signers: signers.map(|value| signer(&value)).collect::<Option<_>>()?,
        })
    }

    /// Compare the signatures of the first `most` people with `pieces`, which together are what was signed.
    pub fn check(&self, pieces: &[&[u8]], most: usize) -> Vec<Checked<'a>> {
        let content = Content {
            pieces,
            hashes: Default::default(),
        };
        let certificates: Vec<Certificate> = self
            .certificates
            .iter()
            .filter_map(|der| Certificate::read(der))
            .collect();
        let check = |signer: &Signer<'a>| {
            let certificate = certificates.iter().position(|it| signer.is_owner_of(it));
            let certificate = certificate.and_then(|at| Certificate::read(certificates[at].der));
            let result = match &certificate {
                Some(certificate) => signer.check(certificate, self.content_type, &content),
                None => Err("The certificate of the signer is not in the file"),
            };
            let (state, problem) = match result {
                Ok(true) => (SignatureState::Fits, None),
                Ok(false) => (SignatureState::Broken, None),
                Err(problem) => (SignatureState::NotChecked, Some(problem)),
            };
            Checked {
                certificate,
                signed_at: signer.attribute(SIGNING_TIME).and_then(|at| time(&at)),
                state,
                problem,
            }
        };
        self.signers.iter().take(most).map(check).collect()
    }
}

fn signer<'a>(value: &Tlv<'a>) -> Option<Signer<'a>> {
    let mut parts = value.values();
    parts.take_if(tlv::INTEGER)?;
    let owner = parts.next()?;
    let issuer = match owner.tag {
        tlv::SEQUENCE => {
            let mut parts = owner.values();
            Some((
                parts.take_if(tlv::SEQUENCE)?,
                parts.take_if(tlv::INTEGER)?.value,
            ))
        }
        _ => None,
    };
    let digest = parts.take_if(tlv::SEQUENCE)?.first(tlv::OID)?.value;
    let attributes = parts.take_if(tlv::PART_0);
    let mut method = parts.take_if(tlv::SEQUENCE)?.values();
    let (method, parameters) = (method.take_if(tlv::OID)?.value, method.next());
    let signature = parts.next()?;
    Some(Signer {
        issuer,
        key_identifier: (owner.tag == 0x80).then_some(owner.value),
        digest,
        attributes,
        method,
        parameters,
        signature: signature.octets(),
    })
}

impl<'a> Signer<'a> {
    fn is_owner_of(&self, certificate: &Certificate) -> bool {
        match (self.issuer, self.key_identifier) {
            (Some((issuer, serial)), _) => {
                issuer.whole == certificate.issuer.whole && serial == certificate.serial
            }
            (None, Some(key)) => certificate.key_identifier() == Some(key),
            (None, None) => false,
        }
    }

    /// The value of an attribute that was signed too. `None` if there are several.
    fn attribute(&self, name: &[u8]) -> Option<Tlv<'a>> {
        let all = self.attributes?.values();
        let mut found = all.filter(|part| part.first(tlv::OID).is_some_and(|n| n.value == name));
        let attribute = found.next().filter(|_| found.next().is_none())?;
        let mut values = attribute.values().find(|v| v.tag == tlv::SET)?.values();
        values.next().filter(|_| values.next().is_none())
    }

    /// Whether the signature is that of the owner of `certificate`, for `content`. An error says why that
    /// cannot be known.
    fn check(
        &self,
        certificate: &Certificate,
        content_type: &[u8],
        content: &Content,
    ) -> Result<bool, &'static str> {
        let hash = Hash::named(self.digest)?;
        match certificate.rsa_bits() {
            Some(..2048) => return Err("Its key is so short that it can be forged"),
            Some(8193..) => return Err("Gantry cannot check keys that are so long"),
            _ => {}
        }
        let method = self.method(hash)?;
        // Without attributes, those of another signature of the same person would pass for a content that
        // they signed.
        let attributes = self.attributes.ok_or(UNCLEAR)?;
        if self.attribute(CONTENT_TYPE).ok_or(UNCLEAR)?.value != content_type {
            return Err(UNCLEAR);
        }
        if self.attribute(MESSAGE_DIGEST).ok_or(UNCLEAR)?.value != content.hash(hash) {
            return Ok(false);
        }
        // Signed as a set, and not as a numbered part.
        let signed = [&[tlv::SET], &attributes.whole[1..]].concat();
        let der = CertificateDer::from(certificate.der);
        let owner = EndEntityCert::try_from(&der);
        let owner = owner.map_err(|_| "The certificate of the signer cannot be read")?;
        let mut has_method = false;
        for known in webpki::ALL_VERIFICATION_ALGS {
            if known.signature_alg_id() != method {
                continue;
            }
            match owner.verify_signature(*known, &signed, &self.signature) {
                Ok(()) => return Ok(true),
                Err(Error::UnsupportedSignatureAlgorithmForPublicKeyContext(_)) => {}
                Err(_) => has_method = true,
            }
        }
        match has_method {
            true => Ok(false),
            false => Err(UNKNOWN),
        }
    }

    /// Some methods name their hash. The others use the one of the content.
    fn method(&self, hash: Hash) -> Result<AlgorithmIdentifier, &'static str> {
        let pkcs1 = |hash: Hash| {
            [
                alg_id::RSA_PKCS1_SHA256,
                alg_id::RSA_PKCS1_SHA384,
                alg_id::RSA_PKCS1_SHA512,
            ][hash as usize]
        };
        let ecdsa = |hash: Hash| {
            [
                alg_id::ECDSA_SHA256,
                alg_id::ECDSA_SHA384,
                alg_id::ECDSA_SHA512,
            ][hash as usize]
        };
        if let Some([kind]) = self.method.strip_prefix(RSA) {
            return match kind {
                1 => Ok(pkcs1(hash)),
                2 | 4 | 5 => Err(OLD),
                10 => {
                    let hash = self.pss_hash().ok_or(UNKNOWN)?;
                    Ok([
                        alg_id::RSA_PSS_SHA256,
                        alg_id::RSA_PSS_SHA384,
                        alg_id::RSA_PSS_SHA512,
                    ][hash as usize])
                }
                11 => Ok(pkcs1(Hash::Sha256)),
                12 => Ok(pkcs1(Hash::Sha384)),
                13 => Ok(pkcs1(Hash::Sha512)),
                _ => Err(UNKNOWN),
            };
        }
        match self.method.strip_prefix(ELLIPTIC_CURVES) {
            Some([2, 1]) => Ok(ecdsa(hash)),
            Some([4, 1]) => Err(OLD),
            Some([4, 3, 2]) => Ok(ecdsa(Hash::Sha256)),
            Some([4, 3, 3]) => Ok(ecdsa(Hash::Sha384)),
            Some([4, 3, 4]) => Ok(ecdsa(Hash::Sha512)),
            _ if self.method == ED25519 => Ok(alg_id::ED25519),
            _ => Err(UNKNOWN),
        }
    }

    /// The hash of a signature with PSS, if it has the parameters that can be checked here: the same hash
    /// everywhere, and as much salt as the hash is long.
    fn pss_hash(&self) -> Option<Hash> {
        let part = |tag| self.parameters?.values().find(|part| part.tag == tag);
        let named = |of: Tlv<'_>| Hash::named(of.first(tlv::OID)?.value).ok();
        let hash = named(part(tlv::PART_0)?.first(tlv::SEQUENCE)?)?;
        let mask = part(tlv::PART_1)?.first(tlv::SEQUENCE)?;
        let mask = mask.values().find(|part| part.tag == tlv::SEQUENCE)?;
        let salt = part(tlv::PART_2)?.first(tlv::INTEGER)?.value;
        (named(mask) == Some(hash) && salt == [hash.length()]).then_some(hash)
    }
}
