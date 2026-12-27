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

use crate::cdr::{is_mail, signed_parts};
use certificate::Certificate;
use cms::{Checked, Signed};

/// In one file, without those in it.
const MOST: usize = 20;
/// How much is hashed for the signatures of a PDF, on top of eight times the file. Each one is about all of
/// the file.
const MOST_HASHED: usize = 256 << 20;
const UNKNOWN: &str = "Somebody unknown";

/// What was signed in a mail, if the signature has it inside.
pub(crate) fn content_of(signature: &[u8]) -> Option<Vec<u8>> {
    Signed::read(signature)?.content
}

/// The signatures of the file `name`, but not of the files in it. `place` says where it is.
pub fn signatures_of(
    place: &str,
    name: &str,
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
    let kind = SignatureKind::Pdf;
    let mut left = MOST_HASHED.saturating_add(file.len().saturating_mul(8));
    let mut has_more = false;
    for (number, range) in pdf::ranges(file).into_iter().enumerate() {
        // One that cannot be is not hashed.
        let cost = if range.end <= file.len() {
            range.end
        } else {
            0
        };
        if number >= MOST {
            has_more = true;
            break;
        }
        if cost > left {
            has_more = true;
            continue;
        }
        left -= cost;
        if range.is_old {
            let problem = "It was made with an old method that can be forged";
            found.push(unreadable(kind, SignatureState::NotChecked, problem));
            continue;
        }
        let Some(bytes) = range.bytes(file) else {
            let problem = "The file does not say correctly what was signed";
            found.push(unreadable(kind, SignatureState::Broken, problem));
            continue;
        };
        let Some(signed) = Signed::read(&bytes.signature) else {
            found.push(unreadable(kind, SignatureState::NotChecked, NOT_READ));
            continue;
        };
        // One in a PDF is by one person.
        for mut checked in signed.check(&bytes.pieces, 1) {
            if bytes.is_added_to && checked.state == SignatureState::Fits {
                checked.state = SignatureState::AddedTo;
            }
            found.push(about(kind, checked, &signed.certificates));
        }
    }
    // The oldest first
    found.reverse();
    if has_more {
        let problem = "There are more signatures in the file than Gantry reads";
        found.push(unreadable(kind, SignatureState::NotChecked, problem));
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
    if !is_mail(name) {
        return found;
    }
    let kind = SignatureKind::Mail;
    for part in signed_parts(file) {
        let signed = Signed::read(&part.signature).filter(|_| !part.is_pgp);
        let Some(signed) = signed else {
            let problem = match part.is_pgp {
                true => "It is one of OpenPGP, which Gantry cannot check",
                false => NOT_READ,
            };
            found.push(unreadable(kind, SignatureState::NotChecked, problem));
            continue;
        };
        let content = part.content.or(signed.content.as_deref()).unwrap_or(&[]);
        let mut all = signed.check(&[content], MOST);
        // What is signed has other ends of lines than what some mail servers pass on.
        if all.iter().any(|one| one.state == SignatureState::Broken) {
            all = signed.check(&[&with_line_ends(content)], MOST);
        }
        for mut checked in all {
            if !part.is_whole && checked.state == SignatureState::Fits {
                checked.state = SignatureState::AddedTo;
            }
            let mut signature = about(kind, checked, &signed.certificates);
            let doubt = signature
                .is_trusted
                .then(|| doubt_about_sender(&signature.emails, part.sender.as_deref()));
            if let Some(Some(doubt)) = doubt {
                signature.is_trusted = false;
                signature.problem = Some(doubt);
            }
            found.push(signature);
        }
    }
    found
}

/// Why a signature is not one of whoever sent the mail, if that is so.
fn doubt_about_sender(emails: &[String], sender: Option<&str>) -> Option<String> {
    let Some(sender) = sender else {
        return Some("The mail does not say clearly which address it is from".to_string());
    };
    if emails
        .iter()
        .any(|email| email.eq_ignore_ascii_case(sender))
    {
        return None;
    }
    Some(match emails.first() {
        Some(email) => {
            format!("The mail says that it is from {sender}, and the certificate is for {email}")
        }
        None => "The certificate does not say which mail address it is for".to_string(),
    })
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
