//! Shapefiles, in which most agencies exchange maps. One map is several files with the same name:
//! shapes (`.shp`), where each of them starts (`.shx`), and a table that says what they are (`.dbf`).
//!
//! Every shape and every row is read and written again, one after the other. Each file is cleaned by
//! itself, in a way that the others still fit: the order of shapes and rows stays.

use std::time::Instant;

use gantry_models::{CdrAnalysisReport, CdrOutcome, CdrPolicy, ProcessingResultCode};

use super::{geopackage, is_timed_out, sha256_hex, ReportCollector};

#[derive(Debug, Clone, Copy, PartialEq)]
pub(super) enum Kind {
    Shapes,
    Index,
    Table,
    /// A whole map in one file
    Package,
}

/// The header that shapes and their index share. Counts in it are in words of 16 bits.
const HEADER: usize = 100;
const CODE: i32 = 9994;
const VERSION: i32 = 1000;

fn i32_be(bytes: &[u8], at: usize) -> Option<i32> {
    Some(i32::from_be_bytes(bytes.get(at..at + 4)?.try_into().ok()?))
}

fn i32_le(bytes: &[u8], at: usize) -> Option<i32> {
    Some(i32::from_le_bytes(bytes.get(at..at + 4)?.try_into().ok()?))
}

fn f64_le(bytes: &[u8], at: usize) -> Option<f64> {
    Some(f64::from_le_bytes(bytes.get(at..at + 8)?.try_into().ok()?))
}

pub(super) fn kind_of(bytes: &[u8], lower_name: &str) -> Option<Kind> {
    if geopackage::is_geopackage(bytes) {
        return Some(Kind::Package);
    }
    let has_header = bytes.len() >= HEADER;
    if has_header && i32_be(bytes, 0) == Some(CODE) && i32_le(bytes, 28) == Some(VERSION) {
        // The first shape has the number 1, and an index starts with where that is.
        let is_index = match i32_be(bytes, HEADER) {
            Some(first) => first == 50,
            None => lower_name.ends_with(".shx"),
        };
        return Some(if is_index { Kind::Index } else { Kind::Shapes });
    }
    Table::read(bytes).ok().map(|_| Kind::Table)
}

#[allow(clippy::too_many_arguments)]
pub(super) fn protect(
    bytes: &[u8],
    kind: Kind,
    file_type: &str,
    original_filename: &str,
    safe_name: &str,
    original_sha256: &str,
    policy: &CdrPolicy,
    started: Instant,
) -> (CdrAnalysisReport, Option<Vec<u8>>) {
    let mut collector = ReportCollector::new();
    let written = match kind {
        Kind::Shapes => shapes(bytes, policy, started, &mut collector),
        Kind::Index => index(bytes, &mut collector),
        Kind::Table => table(bytes, policy, started, &mut collector),
        Kind::Package => geopackage::cleaned(bytes, policy, started, &mut collector),
    };
    let place = match kind {
        Kind::Shapes => "shapes",
        Kind::Index => "index",
        Kind::Table => "table",
        Kind::Package => "map",
    };
    let clean = match written {
        Ok(clean) => Some(clean),
        Err(Problem::Slow) => {
            let reason = format!(
                "Cleaning took longer than {} seconds",
                policy.sys.timeout_secs
            );
            let result = ProcessingResultCode::TimeoutExceeded;
            collector.record_issue(
                9005,
                "SYS-TIMEOUT",
                "sys.limits",
                place,
                reason,
                "high",
                result,
            );
            None
        }
        Err(Problem::Damaged(reason)) => {
            let result = ProcessingResultCode::Rejected;
            collector.record_issue(
                7301,
                "MAP-MALFORMED",
                "map.structure",
                place,
                reason,
                "high",
                result,
            );
            None
        }
    };
    let outcome = match &clean {
        None => CdrOutcome::Disallowed,
        Some(_) if collector.modified => CdrOutcome::Sanitised,
        Some(_) => CdrOutcome::Clean,
    };
    let mime = match kind {
        Kind::Table => "application/dbase",
        Kind::Package => "application/geopackage+sqlite3",
        _ => "application/x-esri-shape",
    };
    let sha256 = clean.as_deref().map(sha256_hex).unwrap_or_default();
    let report = collector.into_report(
        outcome,
        policy,
        "map-cdr",
        file_type,
        original_filename,
        safe_name.to_string(),
        mime.to_string(),
        bytes.len(),
        clean.as_ref().map_or(0, Vec::len),
        original_sha256,
        sha256,
        "signature match",
        started,
        Vec::new(),
        None,
    );
    (report, clean)
}

pub(super) enum Problem {
    Damaged(String),
    Slow,
}

impl From<&str> for Problem {
    fn from(reason: &str) -> Self {
        Self::Damaged(reason.to_string())
    }
}

/// Say that the file has data that no shape or row uses.
fn drop_unused(collector: &mut ReportCollector, count: usize) {
    if count > 0 {
        let what = format!("{count} bytes that belong to no shape and no row");
        collector.record_remedy(7302, "MAP-HIDDEN", "map.structure", "map", what, "medium");
    }
}

/// How long the content of a shape has to be, if its counts are right.
fn length_of(shape: &[u8]) -> Option<Vec<usize>> {
    const DOT: usize = 16;
    let kind = i32_le(shape, 0)?;
    let count = |at: usize| usize::try_from(i32_le(shape, at)?).ok();
    // Third numbers are heights, and fourth ones measures, which may be left out.
    let with_ranges = |flat: usize, dots: usize, has_heights: bool| {
        let range = 16usize.checked_add(dots.checked_mul(8)?)?;
        let start = if has_heights {
            flat.checked_add(range)?
        } else {
            flat
        };
        Some(vec![start, start.checked_add(range)?])
    };
    let lengths = match kind {
        0 => vec![4],
        1 => vec![4 + DOT],
        11 => vec![4 + DOT + 8, 4 + DOT + 16],
        21 => vec![4 + DOT, 4 + DOT + 8],
        8 | 18 | 28 => {
            let dots = count(36)?;
            let flat = 40usize.checked_add(dots.checked_mul(DOT)?)?;
            match kind {
                8 => vec![flat],
                _ => with_ranges(flat, dots, kind == 18)?,
            }
        }
        3 | 5 | 13 | 15 | 23 | 25 | 31 => {
            let (parts, dots) = (count(36)?, count(40)?);
            // Pieces of buildings also say what each part is.
            let for_part = if kind == 31 { 8 } else { 4 };
            let list = 44usize.checked_add(parts.checked_mul(for_part)?)?;
            let flat = list.checked_add(dots.checked_mul(DOT)?)?;
            // Each part starts at one of the dots, after the one before.
            let starts = shape.get(44..44usize.checked_add(parts.checked_mul(4)?)?)?;
            let starts = starts
                .as_chunks::<4>()
                .0
                .iter()
                .map(|start| i32::from_le_bytes(*start));
            let starts: Vec<usize> = starts
                .map(|n| usize::try_from(n).ok())
                .collect::<Option<_>>()?;
            let is_in_order = starts.is_sorted() && starts.iter().all(|start| *start < dots.max(1));
            if !is_in_order {
                return None;
            }
            match kind {
                3 | 5 => vec![flat],
                _ => with_ranges(flat, dots, matches!(kind, 13 | 15 | 31))?,
            }
        }
        _ => return None,
    };
    Some(lengths)
}

fn header(source: &[u8], length: usize) -> Result<Vec<u8>, Problem> {
    let kind = i32_le(source, 32).ok_or("The header is cut short")?;
    if !matches!(
        kind,
        0 | 1 | 3 | 5 | 8 | 11 | 13 | 15 | 18 | 21 | 23 | 25 | 28 | 31
    ) {
        return Err("It has shapes of an unknown kind".into());
    }
    let words = i32::try_from(length / 2).map_err(|_| "It is too large")?;
    let mut out = Vec::with_capacity(length);
    out.extend(CODE.to_be_bytes());
    out.extend([0; 20]);
    out.extend(words.to_be_bytes());
    out.extend(VERSION.to_le_bytes());
    out.extend(kind.to_le_bytes());
    // The part of the world that it covers
    for at in (36..HEADER).step_by(8) {
        out.extend(
            f64_le(source, at)
                .ok_or("The header is cut short")?
                .to_le_bytes(),
        );
    }
    Ok(out)
}

fn shapes(
    bytes: &[u8],
    policy: &CdrPolicy,
    started: Instant,
    collector: &mut ReportCollector,
) -> Result<Vec<u8>, Problem> {
    let kind = i32_le(bytes, 32).ok_or("The header is cut short")?;
    let mut content = Vec::with_capacity(bytes.len());
    let (mut at, mut number, mut used) = (HEADER, 0i32, HEADER);
    // What follows the last shape is not one.
    let end = i32_be(bytes, 24).and_then(|words| usize::try_from(words).ok()?.checked_mul(2));
    let end = end
        .ok_or("The header has an unusual length")?
        .clamp(HEADER, bytes.len());
    while at < end {
        number = number.checked_add(1).ok_or("It has too many shapes")?;
        if number % 4096 == 0 && is_timed_out(started, policy) {
            return Err(Problem::Slow);
        }
        let cut_short = || Problem::Damaged(format!("Shape {number} is cut short"));
        let words = i32_be(bytes, at + 4).ok_or_else(cut_short)?;
        let length = usize::try_from(words)
            .ok()
            .and_then(|words| words.checked_mul(2));
        let length = length.ok_or_else(cut_short)?;
        let shape = bytes.get(at + 8..at + 8 + length).ok_or_else(cut_short)?;
        let own_kind = i32_le(shape, 0).ok_or_else(cut_short)?;
        let is_right = matches!(own_kind, 0) || own_kind == kind;
        let fits = length_of(shape).is_some_and(|lengths| lengths.contains(&length));
        if !is_right || !fits {
            return Err(Problem::Damaged(format!(
                "Shape {number} is not what it says"
            )));
        }
        content.extend(number.to_be_bytes());
        content.extend(words.to_be_bytes());
        content.extend(shape);
        at += 8 + length;
        used += 8 + length;
    }
    collector.object_count = number as usize;
    drop_unused(collector, bytes.len() - used);
    let mut out = header(bytes, HEADER + content.len())?;
    out.extend(content);
    note_header(collector, bytes, &out);
    Ok(out)
}

/// Five numbers in the header have no meaning, and should be zero.
fn note_header(collector: &mut ReportCollector, before: &[u8], after: &[u8]) {
    if before.get(4..24) != after.get(4..24) {
        let what = "Data in the unused part of the header";
        collector.record_remedy(7302, "MAP-HIDDEN", "map.structure", "map", what, "medium");
    }
}

/// The shapes are written one after the other, so where each of them is follows from their lengths.
fn index(bytes: &[u8], collector: &mut ReportCollector) -> Result<Vec<u8>, Problem> {
    let end = i32_be(bytes, 24).and_then(|words| usize::try_from(words).ok()?.checked_mul(2));
    let end = end.ok_or("The header has an unusual length")?;
    let entries = bytes
        .get(HEADER..end.max(HEADER))
        .ok_or("It is cut short")?;
    let (entries, rest) = entries.as_chunks::<8>();
    if !rest.is_empty() {
        return Err("Its last entry is cut short".into());
    }
    let mut out = header(bytes, HEADER + entries.len() * 8)?;
    let (mut place, mut before) = (HEADER as i64 / 2, 0i64);
    for entry in entries {
        let said = i64::from(i32::from_be_bytes([entry[0], entry[1], entry[2], entry[3]]));
        let words = i64::from(i32::from_be_bytes([entry[4], entry[5], entry[6], entry[7]]));
        if said < before || words < 2 {
            return Err("Its shapes are in an unusual order".into());
        }
        before = said + 4 + words;
        let start = i32::try_from(place).map_err(|_| "It is too large")?;
        out.extend(start.to_be_bytes());
        out.extend(&entry[4..]);
        place += 4 + words;
    }
    collector.object_count = entries.len();
    drop_unused(collector, bytes.len() - end.max(HEADER));
    note_header(collector, bytes, &out);
    Ok(out)
}

struct Column {
    /// Its name, kind, length, and number of decimals.
    descriptor: [u8; 32],
    kind: u8,
    length: usize,
}

struct Table {
    columns: Vec<Column>,
    rows: usize,
    row_length: usize,
    /// Where the rows start.
    start: usize,
    /// Which alphabet the text is in.
    code_page: u8,
}

impl Table {
    fn read(bytes: &[u8]) -> Result<Self, &'static str> {
        let head = bytes.get(..32).ok_or("The header is cut short")?;
        // dBASE III, which is what maps use. Others can have formulas and pictures in more files.
        if head[0] != 0x03 {
            return Err("It is a table of a kind that maps do not use");
        }
        let rows = u32::from_le_bytes([head[4], head[5], head[6], head[7]]) as usize;
        let start = usize::from(u16::from_le_bytes([head[8], head[9]]));
        let row_length = usize::from(u16::from_le_bytes([head[10], head[11]]));
        let list = bytes.get(32..start).ok_or("The header is cut short")?;
        let mut columns = Vec::new();
        let (all, _) = list.as_chunks::<32>();
        for descriptor in all.iter().take_while(|descriptor| descriptor[0] != 0x0D) {
            let (kind, length) = (descriptor[11], usize::from(descriptor[16]));
            // Text can be longer, and has the rest of its length where others have their decimals.
            let length = match kind {
                b'C' => length + 256 * usize::from(descriptor[17]),
                _ => length,
            };
            if !matches!(kind, b'C' | b'N' | b'F' | b'D' | b'L') || length == 0 {
                return Err("It has a column of a kind that is not supported");
            }
            columns.push(Column {
                descriptor: *descriptor,
                kind,
                length,
            });
        }
        let has_end = list.get(columns.len() * 32) == Some(&0x0D);
        let sum: usize = columns.iter().map(|column| column.length).sum();
        if !has_end || columns.is_empty() || sum + 1 != row_length {
            return Err("Its header does not fit its rows");
        }
        Ok(Self {
            columns,
            rows,
            row_length,
            start,
            code_page: head[29],
        })
    }
}

fn table(
    bytes: &[u8],
    policy: &CdrPolicy,
    started: Instant,
    collector: &mut ReportCollector,
) -> Result<Vec<u8>, Problem> {
    let table = Table::read(bytes)?;
    let start = 32 + table.columns.len() * 32 + 1;
    let size = table
        .rows
        .checked_mul(table.row_length)
        .ok_or("It is too large")?;
    let rows = bytes
        .get(table.start..table.start.saturating_add(size))
        .ok_or("It is cut short")?;

    let mut out = Vec::with_capacity(start + size + 1);
    // The day of the last change is left out. This one is what GDAL writes.
    out.extend([0x03, 95, 7, 26]);
    out.extend((table.rows as u32).to_le_bytes());
    out.extend((start as u16).to_le_bytes());
    out.extend((table.row_length as u16).to_le_bytes());
    out.extend([0; 20]);
    out[29] = table.code_page;
    let mut is_odd = false;
    for column in &table.columns {
        let name = &column.descriptor[..11];
        let length = name.iter().position(|b| *b == 0).unwrap_or(10).min(10);
        let mut clean = [0; 32];
        for (to, from) in clean.iter_mut().zip(&name[..length]) {
            *to = if *from < b' ' { b'_' } else { *from };
        }
        clean[11] = column.kind;
        clean[16..18].copy_from_slice(&column.descriptor[16..18]);
        let named = [&column.descriptor[..12], &column.descriptor[16..18]];
        is_odd |= named != [&clean[..12], &clean[16..18]];
        out.extend(clean);
    }
    out.push(0x0D);
    if is_odd {
        let what = "Data behind the names of columns";
        collector.record_remedy(7302, "MAP-HIDDEN", "map.structure", "table", what, "medium");
    }

    let (mut deleted, mut controls) = (0usize, 0usize);
    for (number, row) in rows.chunks_exact(table.row_length).enumerate() {
        if number.is_multiple_of(4096) && is_timed_out(started, policy) {
            return Err(Problem::Slow);
        }
        // The shapes go by the number of the row, so it stays, with nothing in it.
        if row[0] == b'*' {
            deleted += usize::from(row[1..].iter().any(|b| *b != b' '));
            out.push(b'*');
            out.resize(out.len() + table.row_length - 1, b' ');
            continue;
        }
        if row[0] != b' ' {
            return Err(Problem::Damaged(format!(
                "Row {} does not start as it should",
                number + 1
            )));
        }
        out.push(b' ');
        let mut rest = &row[1..];
        for column in &table.columns {
            let (cell, after) = rest.split_at(column.length);
            rest = after;
            let is_right = match column.kind {
                b'N' | b'F' => {
                    cell.iter().all(|b| b" 0123456789+-.eE*\0".contains(b))
                        || is_word_for_number(cell)
                }
                b'D' => cell
                    .iter()
                    .all(|b| b.is_ascii_digit() || matches!(b, b' ' | 0)),
                b'L' => cell.iter().all(|b| b" YyNnTtFf?01\0".contains(b)),
                _ => true,
            };
            if !is_right {
                return Err(Problem::Damaged(format!(
                    "Row {} has something else than a number in a column for numbers",
                    number + 1
                )));
            }
            // Programs fill cells with zeros or spaces.
            let filled = cell
                .iter()
                .rposition(|b| *b != 0)
                .map_or(0, |last| last + 1);
            for (at, b) in cell.iter().enumerate() {
                let is_control = *b < b' ' && at < filled;
                controls += usize::from(is_control);
                out.push(if *b < b' ' { b' ' } else { *b });
            }
        }
    }
    out.push(0x1A);
    collector.object_count = table.rows * table.columns.len();
    if deleted > 0 {
        let rows = if deleted == 1 { "row" } else { "rows" };
        let what = format!("The contents of {deleted} deleted {rows} that were still in the file");
        collector.record_remedy(
            7303,
            "MAP-DELETED",
            "map.hidden_data",
            "table",
            what,
            "medium",
        );
    }
    if controls > 0 {
        let what = format!("{controls} characters that nobody sees");
        collector.record_remedy(7302, "MAP-HIDDEN", "map.structure", "table", what, "low");
    }
    // A single byte marks the end.
    let rest = &bytes[table.start + size..];
    let rest = rest.strip_prefix(&[0x1A]).unwrap_or(rest);
    drop_unused(collector, rest.len());
    let list = &bytes[32 + table.columns.len() * 32 + 1..table.start];
    if list.iter().any(|b| *b != 0) {
        drop_unused(collector, list.len());
    }
    Ok(out)
}

/// Some programs write these for numbers that are none.
fn is_word_for_number(cell: &[u8]) -> bool {
    let word = String::from_utf8_lossy(cell);
    let word = word
        .trim_matches([' ', '\0', '-', '+'])
        .to_ascii_lowercase();
    matches!(
        word.as_str(),
        "nan" | "inf" | "infinity" | "1.#inf" | "1.#ind" | "1.#qnan" | "null"
    )
}

/// The text of a table, with a line for each row and a tab between its cells. In the file they touch
/// each other, so that the end of one and the start of the next look like one word.
pub fn table_text(bytes: &[u8]) -> Option<String> {
    let table = Table::read(bytes).ok()?;
    let mut text = String::new();
    let mut add = |cells: Vec<&[u8]>| {
        for (number, cell) in cells.into_iter().enumerate() {
            if number > 0 {
                text.push('\t');
            }
            // Which alphabet it is says another file, if anything does. Most are one of these two.
            match std::str::from_utf8(cell) {
                Ok(cell) => text.push_str(cell.trim_matches(['\0', ' '])),
                Err(_) => text.extend(cell.iter().map(|b| char::from(*b))),
            }
        }
        text.push('\n');
    };
    let name_of = |column: &Column| {
        column.descriptor[..11]
            .iter()
            .take_while(|b| **b != 0)
            .count()
    };
    let names = table.columns.iter();
    add(names
        .map(|column| &column.descriptor[..name_of(column)])
        .collect());
    let rows = bytes.get(table.start..).unwrap_or_default();
    for row in rows.chunks_exact(table.row_length).take(table.rows) {
        let mut rest = &row[1..];
        let cells = table.columns.iter().map(|column| {
            let (cell, after) = rest.split_at(column.length);
            rest = after;
            cell
        });
        add(cells.collect());
    }
    Some(text)
}
