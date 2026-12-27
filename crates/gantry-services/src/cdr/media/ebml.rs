//! Elements of Matroska and WebM files (RFC 8794): a number that says what each one is, a size, and what is in
//! it.

pub(super) type Id = u32;

/// Written by a recorder that did not know how long something would become.
const OPEN: u64 = u64::MAX;

#[derive(Debug, Clone, Copy)]
pub(super) struct Element<'a> {
    pub id: Id,
    pub body: &'a [u8],
    /// Where the body starts in the file
    pub at: usize,
    /// Whether it says no size, or one that is larger than the rest of the file
    pub is_open: bool,
}

/// A number with its length in its first bits. `keeps_mark` leaves these in it, as the names of elements have
/// them.
fn number(data: &[u8], longest: usize, keeps_mark: bool) -> Option<(u64, usize)> {
    let first = *data.first()?;
    let length = first.leading_zeros() as usize + 1;
    let bytes = data.get(..length).filter(|_| length <= longest)?;
    let all = bytes.iter().fold(0u64, |n, b| n << 8 | u64::from(*b));
    let mark = 1u64 << (7 * length);
    Some(match keeps_mark {
        true => (all, length),
        false if all == mark | (mark - 1) => (OPEN, length),
        false => (all & (mark - 1), length),
    })
}

/// A number as blocks have it, in at most four bytes.
pub(super) fn small_number(data: &[u8]) -> Option<(u64, usize)> {
    number(data, 4, false).filter(|(n, _)| *n != OPEN)
}

/// The element at the start of `data`, which starts at `at` in the file, and its whole length.
pub(super) fn element(data: &[u8], at: usize) -> Option<(Element<'_>, usize)> {
    let (id, id_length) = number(data, 4, true)?;
    let (size, size_length) = number(&data[id_length..], 8, false)?;
    let start = id_length + size_length;
    let rest = &data[start..];
    let size = usize::try_from(size).ok().filter(|n| *n <= rest.len());
    let body = &rest[..size.unwrap_or(rest.len())];
    let found = Element {
        id: id as Id,
        body,
        at: at + start,
        is_open: size.is_none(),
    };
    Some((found, start + body.len()))
}

/// The elements in another one. Each has to end in it.
pub(super) fn elements<'a>(outer: &Element<'a>) -> Result<Vec<Element<'a>>, String> {
    const MOST: usize = 100_000;
    let (mut found, mut at) = (Vec::new(), 0);
    while at < outer.body.len() {
        let next = element(&outer.body[at..], outer.at + at);
        let (next, length) = next.filter(|(next, _)| !next.is_open).ok_or_else(broken)?;
        found.push(next);
        at += length;
        if found.len() > MOST {
            return Err("There are too many parts in the recording".to_string());
        }
    }
    Ok(found)
}

pub(super) fn broken() -> String {
    "A part of the recording is damaged".to_string()
}

impl Element<'_> {
    pub fn unsigned(&self) -> Option<u64> {
        let is_one = self.body.len() <= 8;
        is_one.then(|| self.body.iter().fold(0, |n, b| n << 8 | u64::from(*b)))
    }

    fn signed(&self) -> Option<i64> {
        let unused = 64 - 8 * self.body.len().min(8) as u32;
        match self.body.len() {
            0 => Some(0),
            _ => Some((self.unsigned()? << unused) as i64 >> unused),
        }
    }

    pub fn float(&self) -> Option<f64> {
        match self.body.len() {
            4 => Some(f64::from(f32::from_be_bytes(self.body.try_into().ok()?))),
            8 => Some(f64::from_be_bytes(self.body.try_into().ok()?)),
            0 => Some(0.0),
            _ => None,
        }
    }

    /// Letters without what fills them up at the end
    pub fn text(&self) -> String {
        let text = self.body.split(|byte| *byte == 0).next();
        String::from_utf8_lossy(text.unwrap_or_default()).into_owned()
    }

    /// Write a number again, in as few bytes as it needs. `None` if it is none.
    pub fn copy_unsigned(&self, out: &mut Vec<u8>) -> Option<()> {
        put_unsigned(out, self.id, self.unsigned()?);
        Some(())
    }

    pub fn copy_signed(&self, out: &mut Vec<u8>) -> Option<()> {
        let value = self.signed()?;
        let is_sign = |byte: &u8| *byte == if value < 0 { 0xFF } else { 0 };
        let bytes = value.to_be_bytes();
        let mut start = bytes.iter().take_while(|byte| is_sign(byte)).count().min(7);
        // The first bit has to say whether it is less than nothing.
        if start > 0 && (bytes[start] >= 0x80) != (value < 0) {
            start -= 1;
        }
        put(out, self.id, &bytes[start..]);
        Some(())
    }

    pub fn copy_float(&self, out: &mut Vec<u8>) -> Option<()> {
        let value = self.float().filter(|value| value.is_finite())?;
        put(out, self.id, &value.to_be_bytes());
        Some(())
    }
}

fn put_id(out: &mut Vec<u8>, id: Id) {
    let bytes = id.to_be_bytes();
    let start = bytes.iter().take_while(|byte| **byte == 0).count();
    out.extend(&bytes[start..]);
}

pub(super) fn put(out: &mut Vec<u8>, id: Id, body: &[u8]) {
    put_id(out, id);
    let size = body.len() as u64;
    let length = (1..8).find(|n| size < (1 << (7 * n)) - 1).unwrap_or(8);
    let marked = size | 1 << (7 * length);
    out.extend(&marked.to_be_bytes()[8 - length..]);
    out.extend(body);
}

pub(super) fn put_unsigned(out: &mut Vec<u8>, id: Id, value: u64) {
    let bytes = value.to_be_bytes();
    let start = bytes.iter().take_while(|byte| **byte == 0).count().min(7);
    put(out, id, &bytes[start..]);
}

/// Start an element whose size is not known yet. Returns where that has to be written.
pub(super) fn start(out: &mut Vec<u8>, id: Id) -> usize {
    put_id(out, id);
    out.extend([0; 8]);
    out.len()
}

/// Write the size of an element that ends here. `body` is what [`start`] returned.
pub(super) fn end(out: &mut [u8], body: usize) {
    let size = (out.len() - body) as u64 | 1 << 56;
    out[body - 8..body].copy_from_slice(&size.to_be_bytes());
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn numbers_and_sizes_are_read_as_they_are_written() {
        for value in [0, 1, 127, 128, 0xFFFF, u64::MAX] {
            let mut out = Vec::new();
            put_unsigned(&mut out, 0x2AD7B1, value);
            let (found, length) = element(&out, 5).unwrap();
            assert_eq!((found.id, found.unsigned()), (0x2AD7B1, Some(value)));
            assert_eq!((length, found.at), (out.len(), 9));
        }
        for length in [0, 125, 126, 127, 16_381, 16_382, 16_383] {
            let mut out = Vec::new();
            put(&mut out, 0xA3, &vec![7; length]);
            let (found, whole) = element(&out, 0).unwrap();
            assert!(!found.is_open, "{length}");
            assert_eq!((found.body.len(), whole), (length, out.len()));
        }
        let mut out = Vec::new();
        let body = start(&mut out, 0x18538067);
        out.extend(b"abc");
        end(&mut out, body);
        assert_eq!(element(&out, 0).unwrap().0.body, b"abc");
    }

    #[test]
    fn signed_numbers_keep_their_sign() {
        for value in [
            0i64,
            1,
            -1,
            127,
            128,
            -128,
            -129,
            40_000,
            -40_000,
            i64::MIN,
            i64::MAX,
        ] {
            let bytes = value.to_be_bytes();
            let long = Element {
                id: 0xFB,
                body: &bytes,
                at: 0,
                is_open: false,
            };
            let mut out = Vec::new();
            long.copy_signed(&mut out).unwrap();
            let (short, _) = element(&out, 0).unwrap();
            assert_eq!(short.signed(), Some(value), "{out:x?}");
            let mut again = Vec::new();
            short.copy_signed(&mut again).unwrap();
            assert_eq!(out, again);
        }
    }

    #[test]
    fn what_does_not_end_is_open() {
        // No size, and one that is too large
        for data in [&b"\xA3\xFF12"[..], b"\xA3\x8912"] {
            let (found, length) = element(data, 0).unwrap();
            assert!(found.is_open);
            assert_eq!((found.body, length), (&b"12"[..], 4));
        }
        for data in [&b""[..], b"\x00", b"\xA3", b"\x1A\x45", b"\xA3\x00"] {
            assert!(element(data, 0).is_none(), "{data:x?}");
        }
    }
}
