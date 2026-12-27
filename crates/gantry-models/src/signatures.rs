//! Who signed a file before it came to Gantry. Cleaning removes signatures, so this is what is left.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

/// Whether a file is still as it was when somebody signed it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SignatureState {
    /// Nothing was changed since.
    Fits,
    /// The part that was signed is unchanged, but it is not all. Something follows it in a PDF, such as
    /// another signature, and can change what the pages show. Or a mail has other parts.
    AddedTo,
    /// It does not fit: somebody changed the file after it was signed, or made the signature up.
    Broken,
    /// Gantry cannot tell. `problem` says why.
    NotChecked,
}

/// What a signature is on, which says what it covers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SignatureKind {
    Pdf,
    /// It covers the text and the attachments, but not the subject, the date, and the receivers.
    Mail,
    /// Gantry finds these, but does not check them.
    Office,
}

/// One signature of a person or an organisation in a file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileSignature {
    /// The file, and the archives and mails that it is in
    pub place: String,
    pub kind: SignatureKind,
    /// The name in the certificate. Everybody can write any name into one, or take that of somebody else, so
    /// this says who signed only if `is_trusted`.
    pub signer: String,
    /// Who made the certificate
    pub issuer: String,
    /// The mail addresses in the certificate
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub emails: Vec<String>,
    /// The time that the signer's computer had
    pub signed_at: Option<DateTime<Utc>>,
    pub state: SignatureState,
    /// Whether the signature is real, and a certificate that the transfer policy trusts vouches for the
    /// signer
    pub is_trusted: bool,
    /// Why it was not checked, or why the signer is not trusted
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub problem: Option<String>,
}
