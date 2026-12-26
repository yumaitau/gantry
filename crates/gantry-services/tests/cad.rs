//! Drawings and CAD models keep every object and number, and nothing that runs, loads, or hides.

use gantry_models::{CdrAnalysisReport, CdrOutcome, CdrPolicy, PolicyAction};
use gantry_services::cdr::protect_bytes;
use gantry_services::visible_text::displayed_text;

fn clean_with(policy: &CdrPolicy, file: &[u8], name: &str) -> (CdrAnalysisReport, Option<Vec<u8>>) {
    let kind = gantry_identify::identify_bytes_with_name(file, Some(name)).file_type;
    protect_bytes(file, &kind, name, policy)
}

fn clean(file: &[u8], name: &str) -> (CdrAnalysisReport, Option<Vec<u8>>) {
    clean_with(&CdrPolicy::default(), file, name)
}

fn codes(report: &CdrAnalysisReport) -> Vec<&str> {
    let items = report.sanitisation_items.iter();
    let mut codes: Vec<&str> = items.map(|item| item.code.as_str()).collect();
    codes.sort();
    codes
}

/// The cleaned file, in which nothing more is found.
fn cleaned(file: &[u8], name: &str, expected: &[&str]) -> String {
    let (report, out) = clean(file, name);
    let outcome = match expected {
        [] => CdrOutcome::Clean,
        _ => CdrOutcome::Sanitised,
    };
    assert_eq!(report.outcome, outcome, "{name}: {report:?}");
    assert_eq!(codes(&report), expected, "{name}: {report:?}");
    let out = out.unwrap();
    let (again, same) = clean(&out, name);
    assert_eq!(again.outcome, CdrOutcome::Clean, "{name}: {again:?}");
    assert_eq!(same.as_ref(), Some(&out));
    String::from_utf8(out).unwrap()
}

fn refused(file: &[u8], name: &str, why: &str) {
    let (report, out) = clean(file, name);
    assert_eq!(report.outcome, CdrOutcome::Disallowed, "{why}: {report:?}");
    assert!(out.is_none());
    let said = &report.issue_items[0].description;
    assert!(said.contains(why), "{said}");
}

fn step(name: &str, records: &str) -> Vec<u8> {
    format!(
        "ISO-10303-21;\nHEADER;\nFILE_DESCRIPTION(('ViewDefinition [CoordinationView]'),'2;1');\n\
         FILE_NAME({name});\nFILE_SCHEMA(('IFC4'));\nENDSEC;\nDATA;\n{records}\nENDSEC;\n\
         END-ISO-10303-21;\n"
    )
    .into_bytes()
}

const NO_NAME: &str = "'','2026-01-01T10:00:00',(''),(''),'','',''";

#[test]
fn an_ordinary_model_keeps_every_record() {
    let records = "#1=IFCPROJECT('0YvctVUKr0kugbFTf53O9L',$,'Pump station',$,$,$,$,(#2),#3);\n\
        #2=(NAMED_UNIT(*)PLANE_ANGLE_UNIT()SI_UNIT($,.RADIAN.));\n\
        #3=IFCCARTESIANPOINT((-1.,2.5E-07,0.));\n\
        #4=IFCPROPERTYSINGLEVALUE('Use',$,IFCLABEL('Basic Wall:200mm \\X2\\00E4\\X0\\'),$);\n\
        #5=IFCDOCUMENTREFERENCE('https://example.org/spec','1','it''s',$,$);\n\
        #6=IFCPIXELTEXTURE(.T.,.T.,$,$,$,1,1,3,(\"0FF00FF\"));";
    let file = step(NO_NAME, records);
    assert_eq!(cleaned(&file, "a.ifc", &[]).as_bytes(), file);
}

#[test]
fn a_model_does_not_say_who_made_it_and_loads_nothing() {
    let name =
        "'S:\\\\projects\\\\a.ifc','2026-01-01T10:00:00',('Jo'),('Works',''),'x','CAD 14',''";
    let png = include_bytes!("../src/cdr/drawing_removed.png");
    let with_extra = [&png[..], b"hidden behind it"].concat();
    let records = format!(
        "/* internal: ask Kim */\n\
         #1=IFCIMAGETEXTURE(.T.,.T.,$,$,$,'https://tracker.example/a.png?id=7');\n\
         #2=IFCIMAGETEXTURE(.T.,.T.,$,$,$,'textures/brick.png');\n\
         #3=IFCDOCUMENTREFERENCE('file://server/share/run.exe','javascript:alert(1)',$,$,$);\n\
         #4=IFCPROPERTYSINGLEVALUE('File',$,IFCBINARY(\"0504B0304\"),$);\n\
         #5=IFCBLOBTEXTURE(.T.,.T.,$,$,$,'PNG',\"0{}\");\n\
         #6=IFCBLOBTEXTURE(.T.,.T.,$,$,$,'JPG',\"04D5A9000\");",
        hex::encode_upper(with_extra)
    );
    let file = [&step(name, &records)[..], b"PK\x03\x04 more"].concat();
    let out = cleaned(
        &file,
        "a.ifc",
        &[
            "CAD-EMBEDDED",
            "CAD-HIDDEN",
            "CAD-LINKS",
            "CAD-METADATA",
            "IMG-TRAILING",
            "REMOTE-CONTENT",
        ],
    );
    assert!(out.contains("FILE_NAME('','2026-01-01T10:00:00',(''),('',''),'','','');"));
    assert!(out.contains("#1=IFCIMAGETEXTURE(.T.,.T.,$,$,$,'a.png');"));
    assert!(out.contains("'textures/brick.png'"));
    assert!(out.contains("#3=IFCDOCUMENTREFERENCE('run.exe','',$,$,$);"));
    assert!(out.contains("IFCBINARY(\"0\")"));
    for gone in [
        "Kim",
        "tracker",
        "server",
        "4D5A",
        "PK",
        &hex::encode_upper("hidden"),
    ] {
        assert!(!out.contains(gone), "{gone}");
    }
    assert_eq!(
        out.matches("IFCBLOBTEXTURE(.T.,.T.,$,$,$,'PNG',\"089504E47")
            .count(),
        2
    );
}

#[test]
fn the_policy_says_what_happens_to_content_from_the_internet() {
    let address = "https://maps.example/a.png";
    let file = step(
        NO_NAME,
        &format!("#1=IFCIMAGETEXTURE(.T.,.T.,$,$,$,'{address}');"),
    );
    let mut policy = CdrPolicy::default();
    policy.html_svg.remote_content = PolicyAction::Allow;
    let (report, out) = clean_with(&policy, &file, "a.ifc");
    assert_eq!(report.outcome, CdrOutcome::Clean, "{report:?}");
    assert!(String::from_utf8(out.unwrap()).unwrap().contains(address));
    policy.html_svg.remote_content = PolicyAction::Disallow;
    let (report, out) = clean_with(&policy, &file, "a.ifc");
    assert_eq!(report.outcome, CdrOutcome::Disallowed, "{report:?}");
    assert!(out.is_none());
}

#[test]
fn a_damaged_model_is_refused() {
    for (records, why) in [
        ("#1=A(1;", "values"),
        ("#1=A(1,,2);", "values"),
        ("#1=A(1 2);", "values"),
        ("#1=A('x);", "no end"),
        (
            "#1=A(1);\n#1=A(2);",
            "two records with the number 1, in line 9",
        ),
        ("#1=A(\"0XY\");", "bits"),
        ("#1=A(1..2);", "number"),
        ("#1=A(\u{1});", "does not belong"),
        ("just text", "no record"),
        ("/* open", "no end"),
    ] {
        refused(&step(NO_NAME, records), "a.ifc", why);
    }
    let deep = format!("#1=A({}1{});", "(".repeat(100), ")".repeat(100));
    refused(&step(NO_NAME, &deep), "a.ifc", "too many");
    let whole = step(NO_NAME, "#1=A(1);");
    let cut = whole.len() - "END-ISO-10303-21;\n".len();
    refused(&whole[..cut], "a.ifc", "cut short");
    let linked = String::from_utf8(whole).unwrap();
    let linked = linked.replace(
        "DATA;",
        "REFERENCE;\n#2=<https://other.example/b.stp#x>;\nENDSEC;\nDATA;",
    );
    refused(linked.as_bytes(), "a.stp", "other files");
    // The content says what it is, and a browser would go by the name.
    let page = step(NO_NAME, "#1=A('<script>alert(1)</script>');");
    refused(&page, "a.html", "drawing or a CAD model");
}

fn pairs(all: &[(u16, &str)]) -> String {
    all.iter()
        .map(|(code, value)| format!("{code:>3}\n{value}\n"))
        .collect()
}

/// A drawing with these objects on it, and these behind it.
fn dxf(settings: &[(u16, &str)], drawn: &[(u16, &str)], objects: &[(u16, &str)]) -> String {
    let start = [
        (0, "SECTION"),
        (2, "HEADER"),
        (9, "$ACADVER"),
        (1, "AC1027"),
    ];
    let end = (0, "ENDSEC");
    let middle = [end, (0, "SECTION"), (2, "ENTITIES")];
    let behind = [end, (0, "SECTION"), (2, "OBJECTS")];
    let last = [end, (0, "EOF")];
    [&start, settings, &middle, drawn, &behind, objects, &last]
        .map(pairs)
        .concat()
}

const LINE: [(u16, &str); 7] = [
    (0, "LINE"),
    (5, "1F"),
    (100, "AcDbEntity"),
    (8, "Walls"),
    (10, "0.5"),
    (20, "-1.0E-05"),
    (62, "3"),
];

#[test]
fn an_ordinary_drawing_keeps_every_object() {
    let text = [
        (0, "MTEXT"),
        (5, "20"),
        (1, r"{\fArial|b1;Room} C:\\temp"),
        (1000, "a"),
    ];
    let link = [(1001, "PE_URL"), (1000, "https://example.org/spec")];
    let drawn = [&LINE[..], &text, &LINE[..1], &[(5, "21")], &link].concat();
    let file = dxf(
        &[(9, "$LASTSAVEDBY"), (1, "")],
        &drawn,
        &[(0, "DICTIONARY"), (5, "C")],
    );
    assert_eq!(cleaned(file.as_bytes(), "a.dxf", &[]), file);
    // Windows ends lines in another way, and AutoCAD fills numbers up with spaces.
    let other = file.replace('\n', "\r\n").replace("\n3\r", "\n     3\r");
    assert_eq!(cleaned(other.as_bytes(), "a.dxf", &[]), file);
}

#[test]
fn a_drawing_loads_nothing_and_runs_nothing() {
    let drawn = [
        &[(999, "ask Kim")][..],
        &LINE,
        &[(0, "OLE2FRAME"), (5, "30"), (90, "4"), (310, "D0CF11E0")],
        &[(0, "ACAD_PROXY_ENTITY"), (5, "31"), (90, "498")],
        &[
            (0, "CIRCLE"),
            (5, "32"),
            (92, "4"),
            (310, "8C000000"),
            (1000, r"\\server\tools\run.exe"),
        ],
    ]
    .concat();
    let objects = [
        (0, "DICTIONARY"),
        (5, "C"),
        (3, "ACAD_IMAGE_DICT"),
        (350, "40"),
        (3, "ACAD_VBA"),
        (350, "41"),
        (0, "IMAGEDEF"),
        (5, "40"),
        (1, "https://tracker.example/a/site.png"),
        (0, "VBA_PROJECT"),
        (5, "41"),
        (90, "4"),
        (310, "D0CF11E0"),
        (0, "XRECORD"),
        (5, "42"),
        (1, "x"),
        (310, "504B0304"),
        (0, "PDFDEFINITION"),
        (5, "43"),
        (1, r"C:\Users\jo\plan.pdf"),
        (0, "XRECORD"),
        (5, "44"),
        (1, "DWGPROPS COOKIE"),
        (2, "A title"),
        (300, "Client=Kim"),
    ];
    let settings = [
        (9, "$LASTSAVEDBY"),
        (1, "jo"),
        (9, "$CUSTOMPROPERTYTAG"),
        (1, "Client"),
        (9, "$CUSTOMPROPERTY"),
        (1, "Kim"),
        (9, "$INSUNITS"),
        (70, "6"),
    ];
    let more = "0\nSECTION\n2\nTHUMBNAILIMAGE\n90\n4\n310\n28000000\n0\nENDSEC\n";
    let file =
        dxf(&settings, &drawn, &objects).replace("  0\nEOF\n", &format!("{more}0\nEOF\nMZ more"));
    let out = cleaned(
        file.as_bytes(),
        "a.dxf",
        &[
            "CAD-EMBEDDED",
            "CAD-HIDDEN",
            "CAD-LINKS",
            "CAD-MACROS",
            "CAD-METADATA",
            "REMOTE-CONTENT",
        ],
    );
    let kept = [&LINE[..], &[(0, "CIRCLE"), (5, "32"), (1000, "run.exe")]].concat();
    let kept_objects = [
        (0, "DICTIONARY"),
        (5, "C"),
        (3, "ACAD_IMAGE_DICT"),
        (350, "40"),
        (0, "IMAGEDEF"),
        (5, "40"),
        (1, "site.png"),
        (0, "XRECORD"),
        (5, "42"),
        (1, "x"),
        (0, "PDFDEFINITION"),
        (5, "43"),
        (1, "plan.pdf"),
        (0, "XRECORD"),
        (5, "44"),
        (1, "DWGPROPS COOKIE"),
        (2, ""),
        (300, "="),
    ];
    let settings = [(9, "$LASTSAVEDBY"), (1, ""), (9, "$INSUNITS"), (70, "6")];
    assert_eq!(out, dxf(&settings, &kept, &kept_objects));
}

/// Two pictures with one name in different folders are still two.
#[test]
fn entries_named_after_files_keep_names_of_their_own() {
    let list = |names: [&'static str; 4]| {
        let entries = names.map(|name| [(3, name), (350, "40")]);
        let start = [(0, "DICTIONARY"), (5, "C")];
        dxf(&[], &[], &[&start[..], &entries.concat()].concat())
    };
    let file = list([
        r"C:\Users\jo\site.png",
        r"\\server\share\SITE.png",
        "https://tracker.example/site.png?id=7",
        "site.png (2)",
    ]);
    let out = cleaned(file.as_bytes(), "a.dxf", &["CAD-LINKS", "REMOTE-CONTENT"]);
    let left = [
        "site.png",
        "SITE.png (2)",
        "site.png (3)",
        "site.png (2) (2)",
    ];
    assert_eq!(out, list(left));
    let file = list(["Level 1: walls", "Level 1:200", "a/b", "ACAD_GROUP"]);
    assert_eq!(cleaned(file.as_bytes(), "a.dxf", &[]), file);
}

#[test]
fn a_damaged_drawing_is_refused() {
    let whole = dxf(&[], &LINE, &[]);
    for (from, to, why) in [
        ("0.5", "0,5", "A number in LINE"),
        ("0.5", "nan", "A number in LINE"),
        ("  5\n1F", "  5\n1G", "number of an object"),
        (
            "  8\nWalls",
            "8x\nWalls",
            "The number of a value is missing",
        ),
        ("  8\nWalls", "2000\nWalls", "A value in LINE"),
        ("  0\nEOF\n", "", "cut short"),
        ("  0\nENDSEC\n  0\nEOF", "  0\nEOF", "no end or no start"),
    ] {
        let file = whole.replacen(from, to, 1);
        assert_ne!(file, whole);
        refused(file.as_bytes(), "a.dxf", why);
    }
    refused(
        b"0\nSECTION\n2\nOTHER\n0\nENDSEC\n0\nEOF\n",
        "a.dxf",
        "nothing in the drawing",
    );
    let binary = b"AutoCAD Binary DXF\r\n\x1a\0\0\0SECTION\0";
    refused(binary, "a.dxf", "Save the drawing as an ordinary DXF file");
    refused(whole.as_bytes(), "a.svg", "drawing or a CAD model");
    let solid = [(0, "3DSOLID"), (5, "30"), (1, "\u{7}")];
    refused(dxf(&[], &solid, &[]).as_bytes(), "a.dxf", "solid");
}

#[test]
fn letters_outside_of_ascii_stay_in_their_character_set() {
    let file = dxf(&[(9, "$DWGCODEPAGE"), (3, "ANSI_1251")], &LINE, &[]);
    let file = file.replace("Walls", "S:\\@\\@");
    let bytes: Vec<u8> = file
        .bytes()
        .map(|b| if b == b'@' { 0xD1 } else { b })
        .collect();
    let (report, out) = clean(&bytes, "a.dxf");
    assert_eq!(report.outcome, CdrOutcome::Sanitised, "{report:?}");
    let out = out.unwrap();
    assert!(out.windows(6).any(|w| w == b"  8\n\xD1\n"));
}

#[test]
fn texts_are_read_as_people_see_them() {
    let model = step(NO_NAME, "#1=IFCLABEL('PROT\nEC\\X2\\0054\\X0\\ED');");
    let model = String::from_utf8(model).unwrap();
    assert!(displayed_text(&model).unwrap().contains("\nPROTECTED\n"));
    let text = [
        (0, "MTEXT"),
        (3, r"{\fArial|b1;PRO"),
        (1, r"T}\C1;ECTED"),
        (0, "TEXT"),
        (1, "%%uSEC%%uRET"),
    ];
    let shown = displayed_text(&dxf(&[], &text, &[])).unwrap();
    assert_eq!(shown, "PROTECTED\nSECRET\n");
}
