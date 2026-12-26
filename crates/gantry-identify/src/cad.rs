//! Drawings and models of engineers that are text.

use crate::magic::TypeMatch;

const FOR_SCHEMA: usize = 256 * 1024;

fn without_mark(data: &[u8]) -> &[u8] {
    data.strip_prefix(&[0xEF, 0xBB, 0xBF]).unwrap_or(data)
}

/// Whether this is a STEP file (ISO 10303-21), such as an IFC building model.
pub fn is_step(data: &[u8]) -> bool {
    let start = without_mark(data).trim_ascii_start();
    start.starts_with(b"ISO-10303-21;")
}

/// Whether this is a DXF drawing: after any remarks, it starts with a section.
pub fn is_dxf(data: &[u8]) -> bool {
    if data.starts_with(b"AutoCAD Binary DXF\r\n") {
        return true;
    }
    let mut lines = without_mark(data).split(|b| *b == b'\n');
    loop {
        let mut line = || lines.next().map(<[u8]>::trim_ascii);
        match (line(), line()) {
            (Some(b"999"), Some(_)) => {}
            (Some(b"0"), Some(b"SECTION")) => return true,
            _ => return false,
        }
    }
}

pub(crate) fn identify_cad(data: &[u8]) -> Option<TypeMatch> {
    if is_dxf(data) {
        return Some(TypeMatch::new("cad/dxf", "image/vnd.dxf", "DXF drawing"));
    }
    if !is_step(data) {
        return None;
    }
    const SCHEMA: &[u8] = b"FILE_SCHEMA";
    let head = &data[..data.len().min(FOR_SCHEMA)];
    let at = head.windows(SCHEMA.len()).position(|word| word == SCHEMA);
    let schema = head[at.unwrap_or(head.len())..].split(|b| *b == b'\'');
    let is_building = schema.take(2).last().is_some_and(|s| s.starts_with(b"IFC"));
    Some(match is_building {
        true => TypeMatch::new("cad/ifc", "application/x-step", "IFC building model"),
        false => TypeMatch::new("cad/step", "model/step", "STEP CAD model"),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn drawings_and_models_are_known_by_how_they_start() {
        let kind = |data: &[u8]| identify_cad(data).map(|found| found.file_type);
        let step = |schema: &str| {
            format!("\u{FEFF}ISO-10303-21;\r\nHEADER;\nFILE_SCHEMA (( '{schema}' ));").into_bytes()
        };
        assert_eq!(kind(&step("IFC4")).as_deref(), Some("cad/ifc"));
        assert_eq!(kind(&step("AP203")).as_deref(), Some("cad/step"));
        assert_eq!(kind(b"ISO-10303-21;").as_deref(), Some("cad/step"));
        let dxf = b"999\r\nmade by hand\r\n  0\r\nSECTION\r\n  2\r\nHEADER\r\n";
        assert_eq!(kind(dxf).as_deref(), Some("cad/dxf"));
        for other in [&b""[..], b"0", b"0\nEOF\n", b"999\n999\n", b"1\nSECTION\n"] {
            assert_eq!(kind(other), None);
        }
    }
}
