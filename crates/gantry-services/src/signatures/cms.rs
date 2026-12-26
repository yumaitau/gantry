//! Signatures in the Cryptographic Message Syntax (RFC 5652), which PDF files and mails have.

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
const RSA_PSS: u8 = 10;
const ELLIPTIC_CURVES: &[u8] = &[0x2A, 0x86, 0x48, 0xCE, 0x3D];
const ED25519: &[u8] = &[0x2B, 0x65, 0x70];
const SHA1: &[u8] = &[0x2B, 0x0E, 3, 2, 0x1A];
const MD5: &[u8] = &[0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 2, 5];
const SHA2: &[u8] = &[0x60, 0x86, 0x48, 1, 0x65, 3, 4, 2];
const MOST_SIGNERS: usize = 50;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Hash {
    Sha256,
    Sha384,
    Sha512,
}

impl Hash {
    fn of(self, pieces: &[&[u8]]) -> Vec<u8> {
        fn hash<D: Digest>(pieces: &[&[u8]]) -> Vec<u8> {
            let mut hash = D::new();
            pieces.iter().for_each(|piece| hash.update(piece));
            hash.finalize().to_vec()
        }
        match self {
            Hash::Sha256 => hash::<Sha256>(pieces),
            Hash::Sha384 => hash::<Sha384>(pieces),
            Hash::Sha512 => hash::<Sha512>(pieces),
        }
    }
}

struct Signer<'a> {
    /// The certificate by its issuer and number, or by the number of its key
    issuer: Option<(Tlv<'a>, &'a [u8])>,
    key_identifier: Option<&'a [u8]>,
    digest: &'a [u8],
    attributes: Option<Tlv<'a>>,
    method: &'a [u8],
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
    pub fn read(bytes: &'a [u8]) -> Option<Self> {
        let mut outer = tlv::one(bytes)?.values();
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

    /// Compare every signature with `pieces`, which together are what was signed.
    pub fn check(&self, pieces: &[&[u8]]) -> Vec<Checked<'a>> {
        let certificates: Vec<Certificate> = self
            .certificates
            .iter()
            .filter_map(|der| Certificate::read(der))
            .collect();
        let check = |signer: &Signer<'a>| {
            let certificate = certificates.iter().position(|it| signer.is_owner_of(it));
            let certificate = certificate.and_then(|at| Certificate::read(certificates[at].der));
            let result = match &certificate {
                Some(certificate) => signer.check(certificate, self.content_type, pieces),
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
        self.signers.iter().map(check).collect()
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
    let method = parts.take_if(tlv::SEQUENCE)?.first(tlv::OID)?.value;
    let signature = parts.next()?;
    Some(Signer {
        issuer,
        key_identifier: (owner.tag == 0x80).then_some(owner.value),
        digest,
        attributes,
        method,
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

    /// Whether the signature is that of the owner of `certificate`, for `pieces`. An error says why that
    /// cannot be known.
    fn check(
        &self,
        certificate: &Certificate,
        content_type: &[u8],
        pieces: &[&[u8]],
    ) -> Result<bool, &'static str> {
        let hash = match self.digest {
            SHA1 | MD5 => return Err("It was made with an old method that can be forged"),
            digest => match digest.strip_prefix(SHA2) {
                Some([1]) => Hash::Sha256,
                Some([2]) => Hash::Sha384,
                Some([3]) => Hash::Sha512,
                _ => return Err("Gantry does not know the method it was made with"),
            },
        };
        match certificate.rsa_bits() {
            Some(..2048) => return Err("Its key is so short that it can be forged"),
            Some(8193..) => return Err("Gantry cannot check keys that are so long"),
            _ => {}
        }
        let method = self.method(hash)?;
        let signed = match &self.attributes {
            Some(attributes) => {
                let is_same = |name, value: &[u8]| {
                    self.attribute(name)
                        .is_some_and(|found| found.value == value)
                };
                if !is_same(CONTENT_TYPE, content_type)
                    || !is_same(MESSAGE_DIGEST, &hash.of(pieces))
                {
                    return Ok(false);
                }
                // Signed as a set, and not as a numbered part.
                [&[tlv::SET], &attributes.whole[1..]].concat()
            }
            None => pieces.concat(),
        };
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
            false => Err("Gantry does not know the method it was made with"),
        }
    }

    fn method(&self, hash: Hash) -> Result<AlgorithmIdentifier, &'static str> {
        let by_hash = |ids: [AlgorithmIdentifier; 3]| ids[hash as usize];
        if let Some([kind]) = self.method.strip_prefix(RSA) {
            return Ok(by_hash(if *kind == RSA_PSS {
                [
                    alg_id::RSA_PSS_SHA256,
                    alg_id::RSA_PSS_SHA384,
                    alg_id::RSA_PSS_SHA512,
                ]
            } else {
                [
                    alg_id::RSA_PKCS1_SHA256,
                    alg_id::RSA_PKCS1_SHA384,
                    alg_id::RSA_PKCS1_SHA512,
                ]
            }));
        }
        if self.method.starts_with(ELLIPTIC_CURVES) {
            return Ok(by_hash([
                alg_id::ECDSA_SHA256,
                alg_id::ECDSA_SHA384,
                alg_id::ECDSA_SHA512,
            ]));
        }
        match self.method {
            ED25519 => Ok(alg_id::ED25519),
            _ => Err("Gantry does not know the method it was made with"),
        }
    }
}
