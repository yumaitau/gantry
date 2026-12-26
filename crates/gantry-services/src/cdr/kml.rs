//! KML files, the maps of Google Earth. They can load other maps from the internet, and again every
//! few seconds, with the part of the world that somebody looks at. Their texts are web pages.

use std::collections::BTreeSet;
use std::io::Cursor;
use std::time::Instant;

use gantry_models::{CdrOutcome, CdrPolicy, PolicyAction};
use quick_xml::events::{BytesStart, BytesText, Event};
use quick_xml::{Reader, Writer, XmlVersion};

use super::html_svg::{describe_remote, protect_html_svg, remote_host};
use super::{sha256_hex, ReportCollector};

/// Elements that are there to load something, which `href` in them names.
const LOADERS: &[&str] = &[
    "NetworkLink",
    "NetworkLinkControl",
    "Icon",
    "ItemIcon",
    "Link",
    "Url",
    "SoundCue",
    "Alias",
    "GroundOverlay",
    "ScreenOverlay",
    "PhotoOverlay",
];

pub(super) fn is_kml(text: &str) -> bool {
    let mut reader = Reader::from_str(text);
    loop {
        match reader.read_event() {
            Ok(Event::Start(start) | Event::Empty(start)) => return local(&start) == "kml",
            Ok(Event::Eof) | Err(_) => return false,
            Ok(_) => {}
        }
    }
}

fn local(start: &BytesStart) -> String {
    let name = start.local_name();
    let name: &str = name.as_ref();
    name.to_string()
}

/// The map without what it loads from the internet, and without what runs in its texts. The XML itself
/// is checked by the caller, who gets it as it is if it cannot be read.
pub(super) fn cleaned(
    text: &str,
    policy: &CdrPolicy,
    started: Instant,
    collector: &mut ReportCollector,
) -> Option<String> {
    let mut map = Map {
        policy,
        started,
        collector,
        writer: Writer::new(Cursor::new(Vec::new())),
        said: String::new(),
        hosts: BTreeSet::new(),
        count: 0,
    };
    let is_whole = map.read(text);
    let Map {
        hosts,
        count,
        writer,
        ..
    } = map;
    if count > 0 {
        collector.apply_count(
            policy.html_svg.remote_content,
            3010,
            "REMOTE-CONTENT",
            "html_svg.remote_content",
            "kml",
            describe_remote(&hosts),
            "medium",
            count,
        );
    }
    is_whole?;
    String::from_utf8(writer.into_inner().into_inner()).ok()
}

struct Map<'a> {
    policy: &'a CdrPolicy,
    started: Instant,
    collector: &'a mut ReportCollector,
    writer: Writer<Cursor<Vec<u8>>>,
    /// The text since the last tag. It can come in many pieces.
    said: String,
    hosts: BTreeSet<String>,
    count: u32,
}

impl Map<'_> {
    fn note(&mut self, host: String) -> bool {
        self.hosts.insert(host);
        self.count = self.count.saturating_add(1);
        self.policy.html_svg.remote_content == PolicyAction::Sanitise
    }

    fn read(&mut self, text: &str) -> Option<()> {
        let mut reader = Reader::from_str(text);
        loop {
            let event = reader.read_event().ok()?;
            match event {
                Event::Start(start) => {
                    self.write_text()?;
                    let name = local(&start);
                    let inside = reader.buffer_position() as usize;
                    let end = start.to_end().into_owned();
                    let is_leaf = matches!(
                        name.as_str(),
                        "styleUrl" | "href" | "targetHref" | "sourceHref"
                    );
                    if is_leaf || LOADERS.contains(&name.as_str()) {
                        // Look into it first. The reader goes back unless all of it goes.
                        let mut ahead = reader.clone();
                        let span = ahead.read_to_end(end.name()).ok()?;
                        let content = text.get(inside..span.end as usize)?;
                        let host = match is_leaf {
                            true => leads_to(&said_in(content)),
                            false => loaded_by(content),
                        };
                        if let Some(host) = host {
                            if self.note(host) {
                                reader = ahead;
                                continue;
                            }
                        }
                    }
                    let start = self.without_remote_schema(&start)?;
                    self.writer.write_event(Event::Start(start)).ok()?;
                }
                Event::Empty(start) => {
                    self.write_text()?;
                    let start = self.without_remote_schema(&start)?;
                    self.writer.write_event(Event::Empty(start)).ok()?;
                }
                Event::Text(piece) => {
                    let piece = piece.xml_content(XmlVersion::default());
                    self.said
                        .push_str(&quick_xml::escape::unescape(&piece).ok()?);
                }
                Event::CData(piece) => self.said.push_str(piece.as_ref()),
                Event::GeneralRef(piece) => self.said.push_str(&meaning(&piece)?),
                // They go anyway, and what is around them becomes one text.
                Event::Comment(_) => {}
                Event::Eof => {
                    self.write_text()?;
                    return Some(());
                }
                other => {
                    self.write_text()?;
                    self.writer.write_event(other).ok()?;
                }
            }
        }
    }

    /// Texts are shown as web pages, whatever element they are in: some viewers do that with names too.
    fn write_text(&mut self) -> Option<()> {
        let mut said = std::mem::take(&mut self.said);
        if said.is_empty() {
            return Some(());
        }
        if said.contains('<') {
            let (report, clean) = protect_html_svg(
                said.as_bytes(),
                "code/html",
                "text of a map",
                "kml",
                &sha256_hex(said.as_bytes()),
                false,
                "map",
                self.policy,
                self.started,
            );
            match report.outcome {
                CdrOutcome::Disallowed => {
                    let issues = report.issue_items.into_iter();
                    issues.for_each(|item| self.collector.push_issue_item(item));
                    self.collector.disallowed = true;
                    return None;
                }
                CdrOutcome::Sanitised => {
                    self.collector.modified = true;
                    let items = report.sanitisation_items.into_iter();
                    items.for_each(|item| self.collector.push_sanitisation_item(item));
                    let items = report.remedy_items.into_iter();
                    items.for_each(|item| self.collector.push_remedy_item(item));
                    said = String::from_utf8(clean?).ok()?;
                }
                _ => {}
            }
        }
        self.writer
            .write_event(Event::Text(BytesText::new(&said)))
            .ok()
    }

    /// `schemaUrl` can name a file on the internet.
    fn without_remote_schema<'b>(&mut self, start: &BytesStart<'b>) -> Option<BytesStart<'b>> {
        let mut kept = start.to_owned();
        let schema = start.try_get_attribute("schemaUrl").ok()?;
        let host = schema.and_then(|schema| remote_host(schema.value.as_ref()));
        if host.is_some_and(|host| self.note(host)) {
            kept.clear_attributes();
            let attributes = start.attributes().filter_map(Result::ok);
            kept.extend_attributes(attributes.filter(|a| a.key.as_ref() != "schemaUrl"));
        }
        Some(kept)
    }
}

/// What a reference such as `&lt;` stands for.
fn meaning(reference: &quick_xml::events::BytesRef) -> Option<String> {
    if let Some(letter) = reference.resolve_char_ref().ok()? {
        return Some(letter.to_string());
    }
    let name: &str = reference.as_ref();
    quick_xml::escape::resolve_predefined_entity(name).map(str::to_string)
}

/// The text in a piece of XML, without its tags.
fn said_in(content: &str) -> String {
    let mut reader = Reader::from_str(content);
    reader.config_mut().check_end_names = false;
    let mut said = String::new();
    loop {
        match reader.read_event() {
            Ok(Event::Text(piece)) => said.push_str(piece.as_ref()),
            Ok(Event::CData(piece)) => said.push_str(piece.as_ref()),
            Ok(Event::GeneralRef(piece)) => said.push_str(&meaning(&piece).unwrap_or_default()),
            Ok(Event::Eof) | Err(_) => return said,
            Ok(_) => {}
        }
    }
}

/// Where an address in a map leads, if that is on the internet. The usual pins of Google Earth come
/// from Google, as the program itself does, and nobody else learns that somebody looks at them.
fn leads_to(address: &str) -> Option<String> {
    let host = remote_host(address)?;
    let after_host = address
        .trim()
        .split_once("://")
        .map_or("", |(_, rest)| rest);
    let is_usual_pin = after_host.starts_with("maps.google.com/mapfiles/")
        && !after_host.contains(['\\', '@'])
        && !after_host.contains("..");
    (!is_usual_pin).then_some(host)
}

/// Where the first `href` within an element leads, if that is on the internet.
fn loaded_by(content: &str) -> Option<String> {
    let mut reader = Reader::from_str(content);
    reader.config_mut().check_end_names = false;
    loop {
        match reader.read_event() {
            Ok(Event::Start(start))
                if matches!(local(&start).as_str(), "href" | "targetHref" | "sourceHref") =>
            {
                let inside = reader.buffer_position() as usize;
                let span = reader.read_to_end(start.to_end().name()).ok()?;
                let host = leads_to(&said_in(content.get(inside..span.end as usize)?));
                if host.is_some() {
                    return host;
                }
            }
            Ok(Event::Eof) | Err(_) => return None,
            Ok(_) => {}
        }
    }
}
