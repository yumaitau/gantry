//! Reads DER and BER, which certificates and signatures are written in: a tag, a length, and a value.

const DEEPEST: usize = 32;

pub const INTEGER: u8 = 0x02;
pub const BIT_STRING: u8 = 0x03;
pub const OCTET_STRING: u8 = 0x04;
pub const OID: u8 = 0x06;
pub const UTC_TIME: u8 = 0x17;
pub const GENERALIZED_TIME: u8 = 0x18;
pub const SEQUENCE: u8 = 0x30;
pub const SET: u8 = 0x31;
/// The parts that a format numbers instead of naming their type
pub const PART_0: u8 = 0xA0;
pub const PART_1: u8 = 0xA1;
pub const PART_2: u8 = 0xA2;
pub const PART_3: u8 = 0xA3;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Tlv<'a> {
    pub tag: u8,
    pub value: &'a [u8],
    /// With the tag and the length
    pub whole: &'a [u8],
}

/// The values in `0`, one after the other. It ends at the first that cannot be read.
#[derive(Debug, Clone, Copy)]
pub struct Values<'a>(pub &'a [u8]);

impl<'a> Iterator for Values<'a> {
    type Item = Tlv<'a>;

    fn next(&mut self) -> Option<Tlv<'a>> {
        let found = read(self.0, 0)?;
        self.0 = &self.0[found.whole.len()..];
        Some(found)
    }
}

impl<'a> Values<'a> {
    /// The next value, if it has this tag. Otherwise, nothing is taken.
    pub fn take_if(&mut self, tag: u8) -> Option<Tlv<'a>> {
        let mut after = *self;
        let found = after.next().filter(|value| value.tag == tag)?;
        *self = after;
        Some(found)
    }
}

impl<'a> Tlv<'a> {
    pub fn values(&self) -> Values<'a> {
        Values(self.value)
    }

    /// The bytes of an octet string, which BER can write in pieces.
    pub fn octets(&self) -> Vec<u8> {
        let mut out = Vec::new();
        self.add_octets(&mut out, 0);
        out
    }

    fn add_octets(&self, out: &mut Vec<u8>, depth: usize) {
        if self.tag & 0x20 == 0 {
            out.extend_from_slice(self.value);
        } else if depth < DEEPEST {
            self.values()
                .for_each(|piece| piece.add_octets(out, depth + 1));
        }
    }

    /// The next value in it, if this has the tag.
    pub fn first(&self, tag: u8) -> Option<Tlv<'a>> {
        self.values().next().filter(|value| value.tag == tag)
    }
}

fn read(bytes: &[u8], depth: usize) -> Option<Tlv<'_>> {
    let (&tag, rest) = bytes.split_first()?;
    // Longer tags are for more than 30 parts, which nothing here has.
    if tag & 0x1F == 0x1F || depth > DEEPEST {
        return None;
    }
    let (&first, rest) = rest.split_first()?;
    let (length, start) = match first {
        0..=0x7F => (usize::from(first), 2),
        // BER: until two zeros
        0x80 if tag & 0x20 != 0 => {
            let mut at = 0;
            while !rest.get(at..)?.starts_with(&[0, 0]) {
                at += read(&rest[at..], depth + 1)?.whole.len();
            }
            return Some(Tlv {
                tag,
                value: &rest[..at],
                whole: &bytes[..at + 4],
            });
        }
        0x81..=0x84 => {
            let digits = usize::from(first & 0x7F);
            let length = rest.get(..digits)?;
            let length = length
                .iter()
                .fold(0, |all, byte| all << 8 | usize::from(*byte));
            (length, 2 + digits)
        }
        _ => return None,
    };
    let end = start.checked_add(length)?;
    Some(Tlv {
        tag,
        value: bytes.get(start..end)?,
        whole: &bytes[..end],
    })
}

/// The first value, with whatever follows left out.
pub fn one(bytes: &[u8]) -> Option<Tlv<'_>> {
    read(bytes, 0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn values_are_read_with_every_kind_of_length() {
        let long = [&[4, 0x82, 1, 0][..], &[7; 256]].concat();
        assert_eq!(one(&long).unwrap().value, [7; 256]);
        // Pieces, with an end instead of a length
        let pieces = [0x24, 0x80, 4, 2, 1, 2, 4, 1, 3, 0, 0, 9, 9];
        let found = one(&pieces).unwrap();
        assert_eq!(found.octets(), [1, 2, 3]);
        assert_eq!(found.whole, &pieces[..11]);
        let mut values = Values(&[2, 1, 5, 4, 1, 6, 4, 9]);
        assert_eq!(values.take_if(OCTET_STRING), None);
        assert_eq!(values.take_if(INTEGER).unwrap().value, [5]);
        assert_eq!(values.next().unwrap().value, [6]);
        assert_eq!(values.next(), None, "cut short");
    }

    #[test]
    fn nothing_is_read_past_the_end() {
        for bytes in [
            &[][..],
            &[4],
            &[4, 5, 1],
            &[4, 0x84, 0xFF, 0xFF, 0xFF, 0xFF, 1],
            &[0x24, 0x80, 4, 1, 1],
            &[0x1F, 1, 1],
            &[0x24, 0x80].repeat(1000),
        ] {
            assert_eq!(one(bytes), None, "{:?}", &bytes[..bytes.len().min(8)]);
        }
    }
}
