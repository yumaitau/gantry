//! Reads the tables of a SQLite database without SQLite, so that a file that somebody made to attack
//! it does no harm. It takes rows from tables, and nothing from indexes and free pages.

use std::borrow::Cow;

const MAGIC: &[u8] = b"SQLite format 3\0";
const DEEPEST: usize = 40;
const MOST_COLUMNS: usize = 2_000;

#[derive(Debug, Clone, PartialEq)]
pub(crate) enum Value<'a> {
    Null,
    Whole(i64),
    Real(f64),
    Text(String),
    Blob(Cow<'a, [u8]>),
}

/// A line of the list of what is in the database.
#[derive(Debug, Clone, PartialEq)]
pub(crate) struct Entry {
    /// `table`, `index`, `view`, or `trigger`
    pub kind: String,
    pub name: String,
    pub root: usize,
    pub sql: String,
}

#[derive(Debug, Clone, PartialEq)]
pub(crate) struct Column {
    pub name: String,
    /// As it was written, such as `TEXT(20)`
    pub kind: String,
    pub is_needed: bool,
    pub default: Value<'static>,
}

/// What `CREATE TABLE` says.
#[derive(Debug, Clone, Default, PartialEq)]
pub(crate) struct Table {
    pub columns: Vec<Column>,
    /// The column that is the number of the row, which is not written in the row itself.
    pub row_number: Option<usize>,
    pub never_reuses_numbers: bool,
    /// Columns that are different in every row, together
    pub unique: Vec<Vec<usize>>,
}

#[derive(Clone, Copy)]
pub(crate) struct Database<'a> {
    bytes: &'a [u8],
    page_size: usize,
    /// How much of a page is for cells
    usable: usize,
    encoding: u8,
}

type Reads<T> = Result<T, String>;

pub(crate) fn is_database(bytes: &[u8]) -> bool {
    bytes.starts_with(MAGIC)
}

fn number(bytes: &[u8], at: usize, length: usize) -> Option<usize> {
    let digits = bytes.get(at..at + length)?;
    Some(digits.iter().fold(0, |sum, b| sum << 8 | usize::from(*b)))
}

/// A number of up to nine bytes, and how many it takes.
fn varint(bytes: &[u8]) -> Option<(u64, usize)> {
    let mut value: u64 = 0;
    for (n, byte) in bytes.iter().take(9).enumerate() {
        if n == 8 {
            return Some((value << 8 | u64::from(*byte), 9));
        }
        value = value << 7 | u64::from(byte & 0x7F);
        if byte & 0x80 == 0 {
            return Some((value, n + 1));
        }
    }
    None
}

impl<'a> Database<'a> {
    pub(crate) fn open(bytes: &'a [u8]) -> Reads<Self> {
        let damaged = || "The start of the database cannot be read".to_string();
        let page_size = number(bytes, 16, 2).ok_or_else(damaged)?;
        let page_size = if page_size == 1 { 65_536 } else { page_size };
        let reserved = usize::from(*bytes.get(20).ok_or_else(damaged)?);
        let encoding = number(bytes, 56, 4).ok_or_else(damaged)?;
        let is_sound = is_database(bytes)
            && page_size.is_power_of_two()
            && page_size >= 512
            && page_size - reserved >= 480
            && encoding <= 3;
        match is_sound {
            true => Ok(Database {
                bytes,
                page_size,
                usable: page_size - reserved,
                encoding: encoding as u8,
            }),
            false => Err(damaged()),
        }
    }

    /// What the program that made the file calls its format.
    pub(crate) fn application(&self) -> usize {
        number(self.bytes, 68, 4).unwrap_or_default()
    }

    pub(crate) fn version(&self) -> usize {
        number(self.bytes, 60, 4).unwrap_or_default()
    }

    /// Whether there are pages that were given up. What was deleted is still in them.
    pub(crate) fn has_free_pages(&self) -> bool {
        number(self.bytes, 36, 4).unwrap_or_default() > 0
    }

    fn page(&self, number: usize) -> Reads<&'a [u8]> {
        let start = number
            .checked_sub(1)
            .and_then(|n| n.checked_mul(self.page_size));
        let page =
            start.and_then(|start| self.bytes.get(start..start.checked_add(self.page_size)?));
        page.ok_or_else(|| format!("Page {number} of the database is missing"))
    }

    /// Everything that is in the database, in the order in which it was made.
    pub(crate) fn entries(&self) -> Reads<Vec<Entry>> {
        let mut all = Vec::new();
        self.rows(1, |_, values| {
            let mut values = values.into_iter();
            let mut text = || match values.next() {
                Some(Value::Text(text)) => text,
                _ => String::new(),
            };
            let (kind, name) = (text(), text());
            let _belongs_to = text();
            let root = match values.next() {
                Some(Value::Whole(root)) => usize::try_from(root).unwrap_or_default(),
                _ => 0,
            };
            let sql = match values.next() {
                Some(Value::Text(sql)) => sql,
                _ => String::new(),
            };
            all.push(Entry {
                kind,
                name,
                root,
                sql,
            });
            Ok(())
        })?;
        Ok(all)
    }

    /// Give every row of a table, with its number, to `visit`.
    pub(crate) fn rows(
        &self,
        root: usize,
        mut visit: impl FnMut(i64, Vec<Value<'a>>) -> Reads<()>,
    ) -> Reads<()> {
        // A page that comes up twice would make a circle.
        let mut seen = std::collections::HashSet::new();
        let mut ahead = vec![(root, 0)];
        while let Some((number_of_page, depth)) = ahead.pop() {
            let damaged = || format!("Page {number_of_page} of the database cannot be read");
            if depth > DEEPEST || !seen.insert(number_of_page) {
                return Err(damaged());
            }
            let page = self.page(number_of_page)?;
            // The first page has the header of the file before its own.
            let start = if number_of_page == 1 { 100 } else { 0 };
            let kind = page[start];
            let count = number(page, start + 3, 2).ok_or_else(damaged)?;
            let list = start + if kind == 0x05 { 12 } else { 8 };
            let cell = |n: usize| {
                let at = number(page, list + 2 * n, 2)?;
                page.get(at..self.usable).filter(|cell| !cell.is_empty())
            };
            match kind {
                0x05 => {
                    let last = number(page, start + 8, 4).ok_or_else(damaged)?;
                    ahead.push((last, depth + 1));
                    for n in (0..count).rev() {
                        let below = cell(n).and_then(|cell| number(cell, 0, 4));
                        ahead.push((below.ok_or_else(damaged)?, depth + 1));
                    }
                }
                0x0D => {
                    for n in 0..count {
                        let cell = cell(n).ok_or_else(damaged)?;
                        let (length, first) = varint(cell).ok_or_else(damaged)?;
                        let (row, second) = varint(&cell[first..]).ok_or_else(damaged)?;
                        let length = usize::try_from(length).map_err(|_| damaged())?;
                        let content = self.content(&cell[first + second..], length)?;
                        let values = self.values(content).ok_or_else(damaged)?;
                        visit(row as i64, values)?;
                    }
                }
                0x02 | 0x0A => {
                    return Err("A table without row numbers cannot be read".to_string());
                }
                _ => return Err(damaged()),
            }
        }
        Ok(())
    }

    /// The content of a cell, of which a long one goes on in pages of its own.
    fn content(&self, cell: &'a [u8], length: usize) -> Reads<Cow<'a, [u8]>> {
        let damaged = || "A row of the database is cut short".to_string();
        let most = self.usable - 35;
        if length <= most {
            return cell.get(..length).map(Cow::Borrowed).ok_or_else(damaged);
        }
        if length > self.bytes.len() {
            return Err(damaged());
        }
        let least = (self.usable - 12) * 32 / 255 - 23;
        let here = least + (length - least) % (self.usable - 4);
        let here = if here <= most { here } else { least };
        let mut all = Vec::with_capacity(length);
        all.extend(cell.get(..here).ok_or_else(damaged)?);
        let mut next = number(cell, here, 4).ok_or_else(damaged)?;
        while all.len() < length {
            // Every page adds something, so this comes to an end.
            let page = self.page(next)?;
            let part = (length - all.len()).min(self.usable - 4);
            all.extend(&page[4..4 + part]);
            next = number(page, 0, 4).ok_or_else(damaged)?;
        }
        Ok(Cow::Owned(all))
    }

    fn values(&self, content: Cow<'a, [u8]>) -> Option<Vec<Value<'a>>> {
        let (header, mut at) = varint(&content)?;
        let header = usize::try_from(header).ok()?;
        let mut kinds = Vec::new();
        while at < header {
            let (kind, length) = varint(content.get(at..header)?)?;
            kinds.push(kind);
            at += length;
        }
        if kinds.len() > MOST_COLUMNS {
            return None;
        }
        let mut start = header;
        let mut values = Vec::with_capacity(kinds.len());
        for kind in kinds {
            let length = match kind {
                0 | 8 | 9 => 0,
                1..=4 => kind as usize,
                5 => 6,
                6 | 7 => 8,
                10 | 11 => return None,
                _ => usize::try_from((kind - 12) / 2).ok()?,
            };
            let end = start.checked_add(length)?;
            let bytes = content.get(start..end)?;
            values.push(match kind {
                0 => Value::Null,
                8 => Value::Whole(0),
                9 => Value::Whole(1),
                7 => Value::Real(f64::from_be_bytes(bytes.try_into().ok()?)),
                1..=6 => {
                    let sign = if bytes[0] & 0x80 == 0 { 0 } else { -1 };
                    Value::Whole(bytes.iter().fold(sign, |sum, b| sum << 8 | i64::from(*b)))
                }
                _ if kind % 2 == 1 => Value::Text(self.text(bytes)),
                _ => Value::Blob(match &content {
                    Cow::Borrowed(all) => Cow::Borrowed(&all[start..end]),
                    Cow::Owned(_) => Cow::Owned(bytes.to_vec()),
                }),
            });
            start = end;
        }
        Some(values)
    }

    fn text(&self, bytes: &[u8]) -> String {
        let wide = |unit: fn([u8; 2]) -> u16| {
            let units: Vec<u16> = bytes.as_chunks::<2>().0.iter().map(|b| unit(*b)).collect();
            String::from_utf16_lossy(&units)
        };
        match self.encoding {
            2 => wide(u16::from_le_bytes),
            3 => wide(u16::from_be_bytes),
            _ => String::from_utf8_lossy(bytes).into_owned(),
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
enum Token {
    /// A name or a word of the language
    Word(String),
    /// A name in quotes
    Name(String),
    Text(String),
    Number(String),
    Sign(char),
}

impl Token {
    fn is(&self, word: &str) -> bool {
        matches!(self, Token::Word(said) if said.eq_ignore_ascii_case(word))
    }

    fn name(&self) -> Option<&str> {
        match self {
            Token::Word(name) | Token::Name(name) | Token::Text(name) => Some(name),
            _ => None,
        }
    }
}

fn tokens(sql: &str) -> Option<Vec<Token>> {
    let mut all = Vec::new();
    let mut rest = sql;
    while let Some(c) = rest.chars().next() {
        let length = match c {
            c if c.is_whitespace() => c.len_utf8(),
            '-' if rest.starts_with("--") => rest.find('\n').unwrap_or(rest.len()),
            '/' if rest.starts_with("/*") => rest.find("*/").map_or(rest.len(), |end| end + 2),
            '"' | '\'' | '`' | '[' => {
                let end = if c == '[' { ']' } else { c };
                let mut said = String::new();
                let mut at = 1;
                loop {
                    let next = rest[at..].find(end)?;
                    said.push_str(&rest[at..at + next]);
                    at += next + 1;
                    if c == '[' || !rest[at..].starts_with(end) {
                        break;
                    }
                    said.push(end);
                    at += 1;
                }
                all.push(match c {
                    '\'' => Token::Text(said),
                    _ => Token::Name(said),
                });
                at
            }
            c if c.is_ascii_digit() => {
                let is_part = |c: char| c.is_ascii_alphanumeric() || c == '.';
                let end = rest.find(|c| !is_part(c)).unwrap_or(rest.len());
                all.push(Token::Number(rest[..end].to_string()));
                end
            }
            c if c.is_alphanumeric() || c == '_' => {
                let is_part = |c: char| c.is_alphanumeric() || matches!(c, '_' | '$');
                let end = rest.find(|c| !is_part(c)).unwrap_or(rest.len());
                all.push(Token::Word(rest[..end].to_string()));
                end
            }
            c => {
                all.push(Token::Sign(c));
                c.len_utf8()
            }
        };
        rest = &rest[length..];
    }
    Some(all)
}

/// The parts of a list in parentheses, and what comes after it.
fn parts(tokens: &[Token]) -> Option<(Vec<&[Token]>, &[Token])> {
    if tokens.first()? != &Token::Sign('(') {
        return None;
    }
    let mut depth = 0;
    let mut start = 1;
    let mut all = Vec::new();
    for (at, token) in tokens.iter().enumerate() {
        match token {
            Token::Sign('(') => depth += 1,
            Token::Sign(')') => depth -= 1,
            _ => {}
        }
        if depth == 0 || depth == 1 && *token == Token::Sign(',') {
            all.push(&tokens[start..at]);
            start = at + 1;
        }
        if depth == 0 {
            return Some((all, &tokens[at + 1..]));
        }
    }
    None
}

/// Read what a table is from the words that made it. `None` if that is not an ordinary table.
pub(crate) fn table_of(sql: &str) -> Option<Table> {
    let all = tokens(sql)?;
    let start = all.iter().position(|token| *token == Token::Sign('('))?;
    let is_made_so = |token: &Token| token.is("VIRTUAL") || token.is("AS");
    if !all.first()?.is("CREATE") || all[..start].iter().any(is_made_so) {
        return None;
    }
    let (definitions, after) = parts(&all[start..])?;
    if after.iter().any(|token| token.is("WITHOUT")) {
        return None;
    }
    let mut table = Table::default();
    for definition in definitions {
        let first = definition.first()?;
        let rules = ["CONSTRAINT", "PRIMARY", "UNIQUE", "CHECK", "FOREIGN"];
        match rules.iter().any(|rule| first.is(rule)) {
            true => rule(definition, &mut table),
            false => column(definition, &mut table)?,
        }
    }
    let is_sound = !table.columns.is_empty() && table.columns.len() <= MOST_COLUMNS;
    is_sound.then_some(table)
}

fn column(definition: &[Token], table: &mut Table) -> Option<()> {
    const RULES: &[&str] = &[
        "CONSTRAINT",
        "PRIMARY",
        "NOT",
        "NULL",
        "UNIQUE",
        "CHECK",
        "DEFAULT",
        "COLLATE",
        "REFERENCES",
        "GENERATED",
        "AS",
    ];
    let name = definition[0].name()?.to_string();
    let starts_rule = |token: &Token| RULES.iter().any(|rule| token.is(rule));
    let end = definition.iter().skip(1).position(starts_rule);
    let end = end.map_or(definition.len(), |end| end + 1);
    let mut kind = String::new();
    for token in &definition[1..end] {
        match token {
            Token::Word(word) | Token::Name(word) | Token::Number(word) | Token::Text(word) => {
                if !kind.is_empty() && !kind.ends_with(['(', ',']) {
                    kind.push(' ');
                }
                kind.push_str(word);
            }
            Token::Sign(sign) => kind.push(*sign),
        }
    }
    let rules = &definition[end..];
    let has = |words: &[&str]| {
        rules
            .windows(words.len())
            .any(|some| some.iter().zip(words).all(|(token, word)| token.is(word)))
    };
    // What a column that is worked out has is not always in the file.
    if has(&["GENERATED"]) || has(&["AS"]) {
        return None;
    }
    let number = table.columns.len();
    if has(&["PRIMARY", "KEY"]) {
        match kind.eq_ignore_ascii_case("INTEGER") && !has(&["KEY", "DESC"]) {
            true => table.row_number = Some(number),
            false => table.unique.push(vec![number]),
        }
        table.never_reuses_numbers |= has(&["AUTOINCREMENT"]);
    }
    if has(&["UNIQUE"]) {
        table.unique.push(vec![number]);
    }
    let default = rules.iter().position(|token| token.is("DEFAULT"));
    let default = default.map(|at| &rules[at + 1..]).unwrap_or_default();
    let as_number = |digits: &str, sign: i64| match digits.parse::<i64>() {
        Ok(whole) => Value::Whole(sign * whole),
        Err(_) => digits
            .parse()
            .map_or(Value::Null, |real: f64| Value::Real(sign as f64 * real)),
    };
    table.columns.push(Column {
        name,
        kind,
        is_needed: has(&["NOT", "NULL"]),
        default: match default {
            [Token::Text(text), ..] | [Token::Name(text), ..] => Value::Text(text.clone()),
            [Token::Number(digits), ..] => as_number(digits, 1),
            [Token::Sign('-'), Token::Number(digits), ..] => as_number(digits, -1),
            _ => Value::Null,
        },
    });
    Some(())
}

/// A rule for several columns. Those that are not about unique values are left out.
fn rule(definition: &[Token], table: &mut Table) {
    let is_key = definition.iter().any(|token| token.is("PRIMARY"));
    if !is_key && !definition.iter().any(|token| token.is("UNIQUE")) {
        return;
    }
    let list = definition
        .iter()
        .position(|token| *token == Token::Sign('('));
    let Some((names, _)) = list.and_then(|at| parts(&definition[at..])) else {
        return;
    };
    let number_of = |name: &[Token]| {
        let name = name.first()?.name()?;
        let is_it = |column: &Column| column.name.eq_ignore_ascii_case(name);
        table.columns.iter().position(is_it)
    };
    let numbers: Option<Vec<usize>> = names.into_iter().map(number_of).collect();
    let Some(numbers) = numbers else {
        return;
    };
    match numbers[..] {
        [only] if is_key && table.columns[only].kind.eq_ignore_ascii_case("INTEGER") => {
            table.row_number = Some(only);
        }
        _ => table.unique.push(numbers),
    }
}

impl Table {
    /// The values of a row in the order of the columns: with its number, and with what a column that
    /// was added later has in older rows.
    pub(crate) fn whole<'a>(&self, row: i64, mut values: Vec<Value<'a>>) -> Vec<Value<'a>> {
        values.truncate(self.columns.len());
        for column in &self.columns[values.len()..] {
            values.push(column.default.clone());
        }
        if let Some(number) = self.row_number {
            values[number] = Value::Whole(row);
        }
        // Whole numbers in a column for decimals are written short.
        for (value, column) in values.iter_mut().zip(&self.columns) {
            let kind = column.kind.to_ascii_uppercase();
            let is_real = ["REAL", "FLOA", "DOUB"]
                .iter()
                .any(|word| kind.contains(word));
            if let (Value::Whole(whole), true) = (&value, is_real && !kind.contains("INT")) {
                *value = Value::Real(*whole as f64);
            }
        }
        values
    }
}

/// Every text in the tables of a database, each in a line of its own, or `None` if this is not a
/// database. What stands side by side in the file would be read as one word otherwise.
pub(crate) fn texts(bytes: &[u8]) -> Option<String> {
    if !is_database(bytes) {
        return None;
    }
    let mut all = String::new();
    let Ok(database) = Database::open(bytes) else {
        return Some(all);
    };
    let entries = database.entries().unwrap_or_default();
    for entry in &entries {
        all.push_str(&entry.name);
        all.push('\n');
    }
    let tables = entries
        .iter()
        .filter(|entry| entry.kind == "table" && entry.root > 0);
    for entry in tables {
        for column in table_of(&entry.sql).unwrap_or_default().columns {
            all.push_str(&column.name);
            all.push('\n');
        }
        // One that is damaged is read as far as possible. The rest is searched as it stands.
        let _ = database.rows(entry.root, |_, values| {
            for value in values {
                if let Value::Text(text) = value {
                    all.push_str(&text);
                    all.push('\n');
                }
            }
            Ok(())
        });
    }
    Some(all)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_table_is_what_its_words_say() {
        let table = table_of(
            "CREATE TABLE \"a \"\"b\" ( \"fid\" INTEGER PRIMARY KEY AUTOINCREMENT NOT NULL, geom POINT, \
             [the name] TEXT(20) DEFAULT 'it''s' NOT NULL, `n` DOUBLE PRECISION default -1.5, \
             x, -- a remark (\n t DATETIME DEFAULT (strftime('%Y','now')), \
             CONSTRAINT u UNIQUE (geom, \"the name\"), FOREIGN KEY (x) REFERENCES y(z))",
        )
        .unwrap();
        let columns: Vec<(&str, &str, bool)> = table
            .columns
            .iter()
            .map(|c| (c.name.as_str(), c.kind.as_str(), c.is_needed))
            .collect();
        assert_eq!(
            columns,
            [
                ("fid", "INTEGER", true),
                ("geom", "POINT", false),
                ("the name", "TEXT(20)", true),
                ("n", "DOUBLE PRECISION", false),
                ("x", "", false),
                ("t", "DATETIME", false),
            ]
        );
        assert_eq!(table.row_number, Some(0));
        assert!(table.never_reuses_numbers);
        assert_eq!(table.unique, [[1, 2]]);
        assert_eq!(table.columns[2].default, Value::Text("it's".to_string()));
        assert_eq!(table.columns[3].default, Value::Real(-1.5));
        assert_eq!(table.columns[5].default, Value::Null);
        let whole = table.whole(
            7,
            vec![Value::Null, Value::Null, Value::Null, Value::Whole(2)],
        );
        assert_eq!(whole[0], Value::Whole(7));
        assert_eq!(whole[3], Value::Real(2.0));
        assert_eq!(whole.len(), 6);
    }

    #[test]
    fn other_tables_are_not_read() {
        for sql in [
            "CREATE VIRTUAL TABLE a USING rtree(id, x)",
            "CREATE TABLE a (b TEXT PRIMARY KEY) WITHOUT ROWID",
            "CREATE TABLE a (b INT, c INT GENERATED ALWAYS AS (b * 2))",
            "CREATE TABLE a (b, c",
            "CREATE TABLE a (b 'c)",
            "",
        ] {
            assert_eq!(table_of(sql), None, "{sql}");
        }
        let key =
            table_of("CREATE TABLE a (b INT PRIMARY KEY, c INTEGER, PRIMARY KEY (c))").unwrap();
        assert_eq!((key.row_number, key.unique), (Some(1), vec![vec![0]]));
    }
}
