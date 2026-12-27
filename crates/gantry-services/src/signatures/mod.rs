//! Checks the signatures that people put on PDF files and mails before they sent them (ISM-0677).
//! Cleaning changes a file, and no signature survives that. So Gantry looks at them first, and keeps who
//! signed.

mod certificate;
mod cms;
mod office;
mod pdf;
mod tlv;

use chrono::{DateTime, Utc};
use gantry_models::{FileSignature, SignatureKind, SignatureState};

pub use certificate::{Trusted, TrustedSigner};

use crate::cdr::signed_parts;
use certificate::Certificate;
use cms::{Checked, Signed};

/// In one file, without those in it.
const MOST: usize = 100;
const UNKNOWN: &str = "Somebody unknown";

/// What was signed in a mail, if the signature has it inside.
pub(crate) fn content_of(signature: &[u8]) -> Option<Vec<u8>> {
    Signed::read(signature)?.content
}

/// Whether this is a signature that stands next to what was signed, such as `smime.p7s`.
pub fn is_signature(bytes: &[u8]) -> bool {
    bytes.starts_with(&[tlv::SEQUENCE])
        && Signed::read(bytes).is_some_and(|signed| signed.content.is_none())
}

/// The signatures of a PDF file or a mail, but not of the files in it. `place` says where it is.
pub fn signatures_of(
    place: &str,
    file: &[u8],
    trusted: &Trusted,
    now: DateTime<Utc>,
) -> Vec<FileSignature> {
    let about = |kind, checked: Checked, others: &[&[u8]]| {
        let certificate = checked.certificate.as_ref();
        // Anybody can put the certificate of somebody else next to a signature that is none.
        let is_real = matches!(
            checked.state,
            SignatureState::Fits | SignatureState::AddedTo
        );
        let certificate_of_signer = certificate.filter(|_| is_real);
        let doubt = certificate_of_signer.and_then(|it| trusted.problem_with(it, others, now));
        FileSignature {
            place: place.to_string(),
            kind,
            signer: certificate.map_or(UNKNOWN.to_string(), |it| it.owner()),
            issuer: certificate.map_or(UNKNOWN.to_string(), |it| it.issuer_name()),
            emails: certificate.map_or(Vec::new(), |it| it.emails()),
            signed_at: checked.signed_at,
            state: checked.state,
            is_trusted: certificate_of_signer.is_some() && doubt.is_none(),
            problem: checked.problem.map(str::to_string).or(doubt),
        }
    };
    let unreadable = |kind, state, problem: &str| FileSignature {
        place: place.to_string(),
        kind,
        signer: UNKNOWN.to_string(),
        issuer: UNKNOWN.to_string(),
        emails: Vec::new(),
        signed_at: None,
        state,
        is_trusted: false,
        problem: Some(problem.to_string()),
    };
    const NOT_READ: &str = "Gantry cannot read this signature";

    let mut found = Vec::new();
    for place in pdf::places(file) {
        let Some(bytes) = place.signed else {
            let problem = "The file does not say correctly what was signed";
            found.push(unreadable(
                SignatureKind::Pdf,
                SignatureState::Broken,
                problem,
            ));
            continue;
        };
        let Some(signed) = Signed::read(&bytes.signature) else {
            found.push(unreadable(
                SignatureKind::Pdf,
                SignatureState::NotChecked,
                NOT_READ,
            ));
            continue;
        };
        for mut checked in signed.check(&bytes.pieces) {
            if bytes.is_added_to && checked.state == SignatureState::Fits {
                checked.state = SignatureState::AddedTo;
            }
            found.push(about(SignatureKind::Pdf, checked, &signed.certificates));
        }
    }
    for der in office::certificates(file) {
        let checked = Checked {
            certificate: Certificate::read(&der),
            signed_at: None,
            state: SignatureState::NotChecked,
            problem: Some("Gantry finds signatures in Office files, but does not check them"),
        };
        found.push(about(SignatureKind::Office, checked, &[]));
    }
    for part in signed_parts(file) {
        let Some(signed) = Signed::read(&part.signature) else {
            found.push(unreadable(
                SignatureKind::Mail,
                SignatureState::NotChecked,
                NOT_READ,
            ));
            continue;
        };
        let content = part.content.or(signed.content.as_deref()).unwrap_or(&[]);
        let mut all = signed.check(&[content]);
        // What is signed has other ends of lines than what some mail servers pass on.
        if all.iter().any(|one| one.state == SignatureState::Broken) {
            all = signed.check(&[&with_line_ends(content)]);
        }
        for checked in all {
            let mut signature = about(SignatureKind::Mail, checked, &signed.certificates);
            let is_sender = |email: &String| email.eq_ignore_ascii_case(&part.sender);
            if signature.is_trusted && !signature.emails.iter().any(is_sender) {
                signature.is_trusted = false;
                signature.problem = Some(match signature.emails.first() {
                    Some(email) => format!(
                        "The mail says that it is from {}, and the certificate is for {email}",
                        part.sender
                    ),
                    None => "The certificate does not say which mail address it is for".to_string(),
                });
            }
            found.push(signature);
        }
    }
    found.truncate(MOST);
    found
}

/// The text with a carriage return and a line feed at the end of each line, as mails are signed.
fn with_line_ends(text: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(text.len() + text.len() / 40);
    for (at, byte) in text.iter().enumerate() {
        if *byte == b'\n' && (at == 0 || text[at - 1] != b'\r') {
            out.push(b'\r');
        }
        out.push(*byte);
    }
    out
}
