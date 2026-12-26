//! Solids in drawings, which AutoCAD writes as its geometry library does (ACIS). Older versions write
//! them as text, one letter for another, and newer ones as numbers with their kind before each.

const SIGNATURES: [&[u8]; 2] = [b"ACIS BinaryFile", b"ASM BinaryFile4"];

/// Whether all of it is numbers and names as they should be, from the first to the last byte.
pub(super) fn is_sound(solid: &[u8]) -> bool {
    walk(solid).is_some()
}

fn walk(solid: &[u8]) -> Option<()> {
    let start = SIGNATURES.iter().find(|s| solid.starts_with(s))?;
    // The version, two counts, and flags
    let mut rest = solid.get(start.len() + 16..)?;
    let mut names: Vec<&[u8]> = Vec::new();
    loop {
        let (kind, after) = rest.split_first()?;
        let length = match kind {
            // Yes and no, and where a part or a record starts and ends
            0x0A | 0x0B | 0x0F | 0x10 | 0x11 => 0,
            0x04 | 0x0C | 0x15 => 4,
            0x06 | 0x17 => 8,
            0x16 => 16,
            0x13 | 0x14 => 24,
            0x07 | 0x0D | 0x0E => 1 + usize::from(*after.first()?),
            0x12 => 4 + u32::from_le_bytes(after.get(..4)?.try_into().ok()?) as usize,
            _ => return None,
        };
        let value = after.get(..length)?;
        rest = &after[length..];
        match kind {
            0x07 | 0x0D | 0x0E if !value[1..].iter().all(|b| is_plain(*b)) => return None,
            0x12 if !value[4..].iter().all(|b| is_plain(*b)) => return None,
            0x0E => names.push(&value[1..]),
            0x0D => {
                names.push(&value[1..]);
                let is_end = matches!(names[..], [b"End", b"of", b"ACIS" | b"ASM", b"data"]);
                if is_end {
                    return rest.is_empty().then_some(());
                }
                names.clear();
            }
            _ => {}
        }
    }
}

fn is_plain(b: u8) -> bool {
    (0x20..=0x7E).contains(&b) || matches!(b, b'\t' | b'\n' | b'\r')
}

/// Whether a line is one of a solid as text. Every letter but the space stands for another one.
pub(super) fn is_sound_line(line: &[u8]) -> bool {
    line.iter().all(|b| is_plain(*b))
}

#[cfg(test)]
mod tests {
    use super::is_sound;

    #[test]
    fn a_solid_ends_where_it_says() {
        let mut solid = b"ACIS BinaryFile".to_vec();
        solid.extend([0; 16]);
        solid.extend(b"\x07\x04Test\x06\0\0\0\0\0\0\0\0\x0D\x04body\x0C\xFF\xFF\xFF\xFF\x11");
        solid.extend(b"\x0E\x03End\x0E\x02of\x0E\x04ACIS\x0D\x04data");
        assert!(is_sound(&solid));
        for end in 0..solid.len() {
            assert!(!is_sound(&solid[..end]));
        }
        solid.push(0);
        assert!(!is_sound(&solid));
    }
}
