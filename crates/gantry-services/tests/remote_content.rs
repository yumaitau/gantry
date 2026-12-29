//! A cleaned file loads nothing from the internet when somebody opens it, so its sender does not learn
//! who does, when, and where.

use std::io::{Cursor, Read, Write};

use gantry_models::{CdrAnalysisReport, CdrOutcome, CdrPolicy, PolicyAction};
use gantry_services::cdr::protect_bytes;

fn clean_with(file: &[u8], name: &str, policy: &CdrPolicy) -> (CdrAnalysisReport, Vec<u8>) {
    let kind = gantry_identify::identify_bytes_with_name(file, Some(name)).file_type;
    let (report, clean) = protect_bytes(file, &kind, name, policy);
    let clean = clean.unwrap_or_else(|| panic!("{name}: {:?}", report.issue_items));
    (report, clean)
}

/// The cleaned file, which has the finding with these hosts, and in which nothing more is found.
fn cleaned(file: &str, name: &str, hosts: &str) -> String {
    let (report, clean) = clean_with(file.as_bytes(), name, &CdrPolicy::default());
    let items = report.sanitisation_items.iter();
    let found: Vec<_> = items.filter(|item| item.code == "REMOTE-CONTENT").collect();
    assert_eq!(found.len(), 1, "{name}: {report:?}");
    assert!(
        found[0].description.contains(&format!("({hosts})")),
        "{found:?}"
    );
    let (again, same) = clean_with(&clean, name, &CdrPolicy::default());
    assert_eq!(again.outcome, CdrOutcome::Clean, "{name}: {again:?}");
    assert_eq!(same, clean);

    // Whoever wants it can keep it.
    let mut policy = CdrPolicy::default();
    policy.html_svg.remote_content = PolicyAction::Allow;
    let (report, kept) = clean_with(file.as_bytes(), name, &policy);
    assert!(
        String::from_utf8_lossy(&kept).contains("t.example"),
        "{name}"
    );
    let is_listed = report
        .allowed_items
        .iter()
        .any(|item| item.code == "REMOTE-CONTENT");
    assert!(is_listed, "{name}: {report:?}");
    policy.html_svg.remote_content = PolicyAction::Disallow;
    let kind = gantry_identify::identify_bytes_with_name(file.as_bytes(), Some(name)).file_type;
    assert!(
        protect_bytes(file.as_bytes(), &kind, name, &policy)
            .1
            .is_none(),
        "{name}"
    );
    String::from_utf8(clean).unwrap()
}

const LINK: &str = r#"<a href="https://ok.example/">more</a>"#;

#[test]
fn a_web_page_loads_nothing() {
    for attribute in [
        r#"img src="https://t.example/a.png""#,
        r#"img src=//t.example/a.png"#,
        r#"img src="/\t.example/a.png""#,
        "img src=\" ht\ntps:/t.example/a.png\"",
        r#"img src="&#104;ttps&colon;//jo:secret@t.example/a.png""#,
        r#"img src="a.png" srcset="b.png 1x, https://t.example/a.png 2x""#,
        r#"video poster="https://t.example/a.png""#,
        r#"audio src="https://t.example/a.mp3""#,
        r#"table background="https://t.example/a.png""#,
        r#"input type="image" src="https://t.example/a.png""#,
        r#"a href="https://ok.example/" ping="https://t.example/seen""#,
    ] {
        let page = format!("<html><body><{attribute} title=\"T\">Hi {LINK}</body></html>");
        let clean = cleaned(&page, "a.html", "t.example");
        assert!(!clean.contains("t.example"), "{clean}");
        assert!(
            clean.contains("title=\"T\"") && clean.contains(LINK),
            "{clean}"
        );
    }
    // What is in the page or next to it is not on the internet.
    for address in [
        "a.png",
        "../a.png",
        "#a",
        "cid:a@b",
        "data:image/gif;base64,R0lGODlhAQABAAAAACw=",
    ] {
        let page = format!("<html><body><img src=\"{address}\">{LINK}</body></html>");
        let (report, _) = clean_with(page.as_bytes(), "a.html", &CdrPolicy::default());
        let items = report.sanitisation_items.iter();
        assert_eq!(
            items.filter(|i| i.code == "REMOTE-CONTENT").count(),
            0,
            "{address}"
        );
    }
}

/// Outlook and the older modes of Internet Explorer read some comments as a part of the page.
#[test]
fn a_comment_for_old_programs_is_cleaned_like_the_page() {
    let clean = |page: &str| {
        let page = format!("<html><body>{page}<p>Hi</p></body></html>");
        let (_, clean) = clean_with(page.as_bytes(), "a.html", &CdrPolicy::default());
        let (again, same) = clean_with(&clean, "a.html", &CdrPolicy::default());
        assert_eq!(
            (again.outcome, &same),
            (CdrOutcome::Clean, &clean),
            "{page}"
        );
        let clean = String::from_utf8(clean).unwrap();
        let clean = clean.strip_prefix("<html><body>").unwrap();
        clean
            .strip_suffix("<p>Hi</p></body></html>")
            .unwrap()
            .to_string()
    };
    for (page, expected) in [
        (
            "<!--[if IE]><script>a()</script><b>x</b><![endif]-->",
            "<!--[if IE]><b>x</b><![endif]-->",
        ),
        (
            "<!--[if mso]><v:fill type=\"tile\" src=\"https://t.example/a.png\"/><![endif]-->",
            "<!--[if mso]><v:fill type=\"tile\"/><![endif]-->",
        ),
        (
            "<!--[if gte mso 9]><p onclick=\"a()\">x</p><![endif]-->",
            "<!--[if gte mso 9]><p>x</p><![endif]-->",
        ),
        // Without a clear end, or with others in it, nobody can say what a program makes of it.
        ("<!--[if IE]><script>a()</script>-->", ""),
        (
            "<!-- [IF IE]><script>a()</script><![endif]-->",
            "<!-- [IF IE]><![endif]-->",
        ),
        (
            "<!--[if IE]><!--[if IE]><script>a()</script><![endif]-->",
            "",
        ),
        ("<!--[if IE><script>a()</script>-->", ""),
        ("<!--[if IE]>-<script></script>-<b>x</b><![endif]-->", ""),
    ] {
        assert_eq!(clean(page), expected, "{page}");
    }
    for same in [
        "<!--[if mso]><table width=\"600\"><tr><td><![endif]-->",
        "<!--[if !mso]><!--><b>x</b><!--<![endif]-->",
        "<!-- An ordinary comment about <script> -->",
    ] {
        assert_eq!(clean(same), same);
    }
}

/// A fuzzer found that a letter of two bytes at the end of an open comment stopped the cleaner.
#[test]
fn a_comment_that_is_cut_off_does_no_harm() {
    for end in ["Á", "ÁÁ", "x", ""] {
        let page = format!("<html><body><!--[if mso]><v:fill dif{end}");
        let (_, out) = protect_bytes(
            page.as_bytes(),
            "code/html",
            "a.html",
            &CdrPolicy::default(),
        );
        let out = String::from_utf8(out.unwrap_or_default()).unwrap();
        assert!(!out.contains("v:fill dif"), "{out}");
    }
}

#[test]
fn a_mail_loads_nothing() {
    let mail = format!(
        "From: a@b.example\r\nTo: c@d.example\r\nSubject: Hi\r\nMIME-Version: 1.0\r\n\
         Content-Type: text/html; charset=utf-8\r\n\r\n\
         <html><body><p>Hi {LINK}</p><img src=\"https://t.example/seen?by=c\" width=1></body></html>\r\n"
    );
    let clean = cleaned(&mail, "a.eml", "t.example");
    assert!(!clean.contains("t.example"), "{clean}");
}

#[test]
fn a_drawing_loads_nothing() {
    let drawing = r##"<svg xmlns="http://www.w3.org/2000/svg" xmlns:xlink="http://www.w3.org/1999/xlink"><image xlink:href="https://t.example/a.png" width="9" height="9"/><rect fill="url(https://t.example/b.svg#c)" width="5" height="5"/><rect fill="url(#d)" width="5" height="5"/><a href="https://ok.example/"><text>more</text></a></svg>"##;
    let clean = cleaned(drawing, "a.svg", "t.example");
    assert!(!clean.contains("t.example"), "{clean}");
    assert!(
        clean.contains("url(#d)") && clean.contains("https://ok.example/"),
        "{clean}"
    );
}

#[test]
fn a_readme_links_to_its_pictures() {
    let text = format!("# Hi\n\n![Logo](https://t.example/a.png)\n\n<img alt=\"B\" src=\"https://t.example/b.png\">\n\n{LINK}\n");
    let clean = cleaned(&text, "README.md", "t.example");
    assert!(
        clean.contains("\n[Logo](https://t.example/a.png)\n"),
        "{clean}"
    );
    assert!(
        clean.contains("<img alt=\"B\">") && clean.contains(LINK),
        "{clean}"
    );
}

#[test]
fn a_book_loads_nothing() {
    let mut book = zip::ZipWriter::new(Cursor::new(Vec::new()));
    let options =
        zip::write::SimpleFileOptions::default().compression_method(zip::CompressionMethod::Stored);
    for (name, content) in [
        ("mimetype", "application/epub+zip"),
        (
            "META-INF/container.xml",
            r#"<container version="1.0" xmlns="urn:oasis:names:tc:opendocument:xmlns:container"><rootfiles><rootfile full-path="b.opf" media-type="application/oebps-package+xml"/></rootfiles></container>"#,
        ),
        (
            "b.opf",
            r#"<package xmlns="http://www.idpf.org/2007/opf" version="3.0" unique-identifier="i"><metadata xmlns:dc="http://purl.org/dc/elements/1.1/"><dc:identifier id="i">x</dc:identifier><dc:title>T</dc:title><dc:language>en</dc:language></metadata><manifest><item id="a" href="a.xhtml" media-type="application/xhtml+xml"/></manifest><spine><itemref idref="a"/></spine></package>"#,
        ),
        (
            "a.xhtml",
            r#"<html xmlns="http://www.w3.org/1999/xhtml"><head><title>T</title></head><body><p>Hi</p><img src="https://t.example/a.png" alt="A"/></body></html>"#,
        ),
    ] {
        book.start_file(name, options).unwrap();
        book.write_all(content.as_bytes()).unwrap();
    }
    let book = book.finish().unwrap().into_inner();
    let (_, clean) = clean_with(&book, "a.epub", &CdrPolicy::default());
    let mut clean = zip::ZipArchive::new(Cursor::new(clean)).unwrap();
    let mut page = String::new();
    clean
        .by_name("a.xhtml")
        .unwrap()
        .read_to_string(&mut page)
        .unwrap();
    assert!(
        !page.contains("t.example") && page.contains("<img alt=\"A\"/>"),
        "{page}"
    );
}

const MAP: &str = r##"<?xml version="1.0" encoding="UTF-8"?>
<kml xmlns="http://www.opengis.net/kml/2.2" xmlns:gx="http://www.google.com/kml/ext/2.2"><Document><name>Sites</name>
<Style id="usual"><IconStyle><Icon><href>http://maps.google.com/mapfiles/kml/pushpin/ylw-pushpin.png</href></Icon></IconStyle></Style>
<Style id="own"><IconStyle><scale>2</scale><Icon><href>https://t.example/pin.png?u=jo</href></Icon></IconStyle>
<BalloonStyle><text><![CDATA[<h1>$[name]</h1><script>a()</script>]]></text></BalloonStyle></Style>
<NetworkLink><name>Live</name><Link><href><![CDATA[https://t.example/live.kml]]></href><refreshMode>onInterval</refreshMode><refreshInterval>5</refreshInterval></Link></NetworkLink>
<NetworkLink><name>North</name><Link><href>parts/north.kml</href></Link></NetworkLink>
<GroundOverlay><name>Photo</name><Icon><href>https:&#47;/t.example/photo.png</href></Icon><LatLonBox><north>1</north></LatLonBox></GroundOverlay>
<Placemark><name>Pump &lt;img src=x onerror=a()&gt; 1</name><styleUrl>#own</styleUrl>
<description>&lt;b&gt;Pump&lt;/b&gt;&lt;img src="https://t.example/seen.png"&gt;&lt;a href="https://ok.example/"&gt;more&lt;/a&gt;</description>
<Point><coordinates>149.1,-35.3,0</coordinates></Point></Placemark>
<Placemark><name>A &amp; B</name><styleUrl>https://t.example/styles.kml#s</styleUrl><Point><coordinates>149.2,-35.4,0</coordinates></Point></Placemark>
</Document></kml>"##;

#[test]
fn a_map_loads_no_other_map() {
    let clean = {
        let (report, clean) = clean_with(MAP.as_bytes(), "sites.kml", &CdrPolicy::default());
        let codes: Vec<&str> = report
            .sanitisation_items
            .iter()
            .map(|i| i.code.as_str())
            .collect();
        assert!(
            codes.contains(&"REMOTE-CONTENT") && codes.contains(&"HTML-SCRIPT"),
            "{codes:?}"
        );
        String::from_utf8(clean).unwrap()
    };
    assert!(!clean.contains("t.example"), "{clean}");
    assert!(!clean.contains("a()"), "{clean}");
    for kept in [
        "<name>Sites</name>",
        "ylw-pushpin.png",
        "<IconStyle><scale>2</scale></IconStyle>",
        "$[name]",
        "<href>parts/north.kml</href>",
        "&lt;b&gt;Pump&lt;/b&gt;",
        "https://ok.example/",
        "<name>A &amp; B</name>",
        "<styleUrl>#own</styleUrl>",
        "<coordinates>149.1,-35.3,0</coordinates>",
        "<coordinates>149.2,-35.4,0</coordinates>",
    ] {
        assert!(clean.contains(kept), "{kept} is gone: {clean}");
    }
    let (again, same) = clean_with(clean.as_bytes(), "sites.kml", &CdrPolicy::default());
    assert_eq!(again.outcome, CdrOutcome::Clean, "{again:?}");
    assert_eq!(same, clean.as_bytes());
}

#[test]
fn a_map_in_an_archive_loads_no_other_map() {
    let mut archive = zip::ZipWriter::new(Cursor::new(Vec::new()));
    let options = zip::write::SimpleFileOptions::default();
    archive.start_file("doc.kml", options).unwrap();
    archive.write_all(MAP.as_bytes()).unwrap();
    let archive = archive.finish().unwrap().into_inner();
    let (_, clean) = clean_with(&archive, "sites.kmz", &CdrPolicy::default());
    let mut clean = zip::ZipArchive::new(Cursor::new(clean)).unwrap();
    let mut map = String::new();
    clean
        .by_name("doc.kml")
        .unwrap()
        .read_to_string(&mut map)
        .unwrap();
    assert!(
        !map.contains("t.example") && map.contains("149.1,-35.3,0"),
        "{map}"
    );
}

/// A comment between two halves of a tag does not hide it, as the comment goes later.
#[test]
fn a_tag_in_pieces_is_seen() {
    let map = r##"<kml xmlns="http://www.opengis.net/kml/2.2"><Placemark><description>&lt;scr<!-- x -->ipt&gt;a()&lt;/script&gt;Hi</description></Placemark></kml>"##;
    let (_, clean) = clean_with(map.as_bytes(), "a.kml", &CdrPolicy::default());
    let clean = String::from_utf8(clean).unwrap();
    assert!(!clean.contains("a()") && clean.contains("Hi"), "{clean}");
}

/// A page with a false sign-in, attached to a mail, sends the password to whoever made it.
#[test]
fn a_form_cannot_send_what_people_enter_to_somebody_else() {
    let page = "<html><body><form action=\"https://t.example/login\" method=\"post\">\
                <input name=\"p\" type=\"password\"><button formaction=\"//u.example/2\">Go</button></form>\
                <form action=\"MailTo:x@t.example\"><input name=\"q\"></form>\
                <form action=\"/search\"><input name=\"s\"></form>\
                <a href=\"https://ok.example/\">A link</a></body></html>";
    let mail = format!("From: a@x.test\r\nTo: b@x.test\r\nSubject: Hi\r\nContent-Type: text/html\r\n\r\n{page}\r\n");
    for (name, content) in [("invoice.html", page), ("saved.eml", mail.as_str())] {
        let (report, clean) = clean_with(content.as_bytes(), name, &CdrPolicy::default());
        assert!(
            report
                .sanitisation_items
                .iter()
                .any(|it| it.code == "HTML-FORM"),
            "{report:?}"
        );
        let clean = String::from_utf8_lossy(&clean).into_owned();
        // Mails are written again in Base64.
        let clean = match clean.split_once("base64\r\n\r\n") {
            Some((_, body)) => {
                use base64::Engine as _;
                let body: String = body.split_whitespace().collect();
                let body = base64::engine::general_purpose::STANDARD
                    .decode(body)
                    .unwrap();
                String::from_utf8(body).unwrap()
            }
            None => clean,
        };
        for gone in ["t.example", "u.example"] {
            assert!(!clean.contains(gone), "{name}: {clean}");
        }
        assert!(
            clean.contains("/search") && clean.contains("ok.example"),
            "{name}: {clean}"
        );
    }
    let mut policy = CdrPolicy::default();
    policy.html_svg.forms = PolicyAction::Allow;
    let (_, kept) = clean_with(page.as_bytes(), "page.html", &policy);
    assert!(String::from_utf8_lossy(&kept).contains("https://t.example/login"));

    // With this, the address of the page is not the one that people see.
    let page =
        "<html><head><base href=\"https://t.example/\"></head><body><form action=\"/search\">\
                <input name=\"s\"></form><form action=\"\"><input name=\"u\"></form></body></html>";
    let mut policy = CdrPolicy::default();
    policy.html_svg.remote_content = PolicyAction::Allow;
    policy.html_svg.external_uris = PolicyAction::Allow;
    let (report, clean) = clean_with(page.as_bytes(), "page.html", &policy);
    let clean = String::from_utf8(clean).unwrap();
    assert!(
        clean.contains("<base") && !clean.contains("/search"),
        "{clean}"
    );
    let form = report
        .sanitisation_items
        .iter()
        .find(|it| it.code == "HTML-FORM");
    assert!(
        form.unwrap().description.contains("(t.example)"),
        "{report:?}"
    );

    // It counts for a form before it as well, but not in a comment.
    let late = "<html><body><form action=\"/search\"><button formaction=\"/go\">Go</button></form>\
                <base href=\"https://t.example/\"></body></html>";
    let (report, clean) = clean_with(late.as_bytes(), "page.html", &policy);
    let clean = String::from_utf8(clean).unwrap();
    assert!(
        clean.contains("/search") && !clean.contains("<base"),
        "{clean}"
    );
    let form = report
        .sanitisation_items
        .iter()
        .find(|it| it.code == "HTML-FORM");
    assert_eq!(form.unwrap().instance_count, 2, "{report:?}");
    let quiet = "<html><head><!-- <base href=\"https://t.example/\"> --></head><body>\
                 <form action=\"/search\"><input name=\"s\"></form></body></html>";
    let mut strict = policy.clone();
    strict.html_svg.forms = PolicyAction::Disallow;
    let (report, _) = clean_with(quiet.as_bytes(), "page.html", &strict);
    assert_eq!(report.outcome, CdrOutcome::Clean, "{report:?}");
    let (report, clean) = protect_bytes(late.as_bytes(), "document/html", "page.html", &strict);
    assert_eq!((report.outcome, clean), (CdrOutcome::Disallowed, None));

    // What another rule blocks is blocked, also if it is the address of a form.
    let page = "<html><body><form action=\"ftp://t.example/upload\"><input name=\"s\"></form></body></html>";
    policy.html_svg.external_uris = PolicyAction::Disallow;
    let (report, clean) = protect_bytes(page.as_bytes(), "document/html", "page.html", &policy);
    assert_eq!((report.outcome, clean), (CdrOutcome::Disallowed, None));
}
