//! Goes through a file and every file in it: in archives, in mails, and in documents.

use gantry_identify::identify_bytes_with_name;
use gantry_models::FileKind;
use gantry_services::signatures::is_signature;
use gantry_services::{extract_mime_parts, files_inside, MimePartKind};

use crate::file_kinds::kind_of;

const DEEPEST: usize = 6;
const MOST_FILES: usize = 5_000;

pub(crate) struct FileWithin<'a> {
    pub name: &'a str,
    /// Its name, after those of the archives and mails that it is in
    pub place: &'a str,
    pub kind: FileKind,
    pub bytes: &'a [u8],
    /// The number of the file that it is in, counted from 0 in the order of the visits
    pub within: Option<usize>,
}

/// Show `visit` the file, and then every file in it. Returns whether all could be looked at.
pub(crate) fn every_file(name: &str, bytes: &[u8], visit: &mut dyn FnMut(FileWithin<'_>)) -> bool {
    let mut walk = Walk {
        visit,
        count: 0,
        is_complete: true,
    };
    walk.look_at(name, name, bytes, None, 0);
    walk.is_complete
}

struct Walk<'v> {
    visit: &'v mut dyn FnMut(FileWithin<'_>),
    count: usize,
    is_complete: bool,
}

impl Walk<'_> {
    fn look_at(
        &mut self,
        name: &str,
        place: &str,
        bytes: &[u8],
        within: Option<usize>,
        depth: usize,
    ) {
        let number = self.count;
        self.count += 1;
        if self.count > MOST_FILES {
            self.is_complete = false;
            return;
        }
        let file_type = identify_bytes_with_name(bytes, Some(name)).file_type;
        let kind = kind_of(&file_type, name, bytes);
        (self.visit)(FileWithin {
            name,
            place,
            kind,
            bytes,
            within,
        });
        let inside: Vec<(String, Vec<u8>)> = if kind == FileKind::Email {
            // The text of a mail is not a file, and neither is its signature. A mail in it is one, and
            // is looked at in turn.
            let is_file = |kind| matches!(kind, MimePartKind::Attachment | MimePartKind::Message);
            let parts = extract_mime_parts(bytes).unwrap_or_default().into_iter();
            parts
                .filter(|part| is_file(part.kind) && !part.bytes.is_empty())
                .filter(|part| !is_signature(&part.bytes))
                .map(|part| (part.name, part.bytes))
                .collect()
        } else {
            let is_office = file_type.starts_with("document/o");
            let can_hold_files = file_type.starts_with("archive/")
                || file_type.starts_with("document/")
                || bytes.starts_with(b"PK\x03\x04");
            if !can_hold_files {
                return;
            }
            let (files, is_complete) = files_inside(name, bytes);
            self.is_complete &= is_complete;
            let is_file = |name: &str| !is_office || name.contains("embeddings/");
            files
                .into_iter()
                .filter(|(name, _)| is_file(name))
                .collect()
        };
        if depth >= DEEPEST && !inside.is_empty() {
            self.is_complete = false;
            return;
        }
        for (name, bytes) in inside {
            let place = format!("{place} → {name}");
            self.look_at(&name, &place, &bytes, Some(number), depth + 1);
        }
    }
}
