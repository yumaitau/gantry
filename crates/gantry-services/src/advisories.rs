//! Vulnerability data that administrators bring in, for servers that cannot ask OSV.dev.
//!
//! OSV publishes a ZIP file for each ecosystem, such as npm or PyPI, with one JSON file for each
//! advisory. An import turns one into a small database, `<ecosystem>.db`. It takes the place of the one
//! before only when it is complete, and lookups that are under way finish with the old one.

use std::collections::{BTreeMap, HashMap};
use std::fs::{self, File};
use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::sync::{Mutex, OnceLock, PoisonError};

use anyhow::{bail, ensure, Context, Result};
use chrono::{DateTime, Utc};
use rusqlite::{params, Connection, OpenFlags};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};

use crate::sbom_vuln::{
    normalize_osv_ecosystem, normalize_package_name, parse_osv_object, OfflineVulnDb,
    SbomComponent, VulnAdvisory, VulnFinding,
};

/// The ecosystems whose packages Gantry finds in files, and what their users call them.
const ECOSYSTEMS: [(&str, &str); 8] = [
    ("cargo", "crates.io"),
    ("golang", "Go"),
    ("maven", "Maven"),
    ("npm", "npm"),
    ("nuget", "NuGet"),
    ("composer", "Packagist"),
    ("pypi", "PyPI"),
    ("rubygems", "RubyGems"),
];
const MAX_ENTRIES: usize = 3_000_000;
const MAX_ENTRY_BYTES: u64 = 32 * 1024 * 1024;
const MAX_TOTAL_BYTES: u64 = 16 * 1024 * 1024 * 1024;
/// Data that is older than this gets a remark in the results.
const DAYS_UNTIL_OLD: i64 = 30;

static FOLDER: OnceLock<PathBuf> = OnceLock::new();

/// Where the server keeps the data. Without this, nothing that was imported is used.
pub fn use_folder(folder: PathBuf) {
    let _ = FOLDER.set(folder);
}

/// The data of this server.
pub fn imported() -> Option<Advisories> {
    FOLDER.get().map(|folder| Advisories::new(folder.clone()))
}

/// The data for one ecosystem.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AdvisorySet {
    /// As in package URLs, for example `golang`.
    pub ecosystem: String,
    /// As OSV writes it, for example `Go`.
    pub name: String,
    pub advisories: u64,
    pub packages: u64,
    /// When the newest advisory was changed, which says how old the data is.
    pub newest: DateTime<Utc>,
    pub imported_at: DateTime<Utc>,
    pub imported_by: String,
    /// SHA-256 of the ZIP file.
    pub sha256: String,
}

impl AdvisorySet {
    pub fn is_old(&self, now: DateTime<Utc>) -> bool {
        (now - self.newest).num_days() > DAYS_UNTIL_OLD
    }
}

/// What the data says about some packages.
#[derive(Debug, Default)]
pub struct Found {
    pub findings: Vec<VulnFinding>,
    /// Ecosystems of packages in the file for which there is no data.
    pub missing: Vec<&'static str>,
    /// What people should know about the data that was used.
    pub remarks: Vec<String>,
}

pub struct Advisories {
    folder: PathBuf,
}

impl Advisories {
    pub fn new(folder: PathBuf) -> Self {
        Self { folder }
    }

    fn file(&self, ecosystem: &str) -> PathBuf {
        self.folder.join(format!("{ecosystem}.db"))
    }

    /// The data for `ecosystem`, or `None` if there is none.
    fn open(&self, ecosystem: &str) -> Result<Option<Connection>> {
        let file = self.file(ecosystem);
        if !file.try_exists()? {
            return Ok(None);
        }
        Ok(Some(Connection::open_with_flags(
            file,
            OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )?))
    }

    fn set(&self, ecosystem: &str) -> Result<Option<AdvisorySet>> {
        let Some(db) = self.open(ecosystem)? else {
            return Ok(None);
        };
        let about: String = db.query_row("SELECT about FROM about", [], |row| row.get(0))?;
        Ok(Some(serde_json::from_str(&about)?))
    }

    /// What there is, with the ID and the name of each ecosystem. An error is about data that cannot be read.
    pub fn sets(&self) -> Vec<(&'static str, &'static str, Result<AdvisorySet>)> {
        let set =
            |(id, name): (&'static str, &'static str)| Some((id, name, self.set(id).transpose()?));
        ECOSYSTEMS.into_iter().filter_map(set).collect()
    }

    /// Forgets the data for an ecosystem. `false` if there was none.
    pub fn remove(&self, ecosystem: &str) -> Result<bool> {
        let Some((id, _)) = ECOSYSTEMS.iter().find(|(id, _)| *id == ecosystem) else {
            return Ok(false);
        };
        match fs::remove_file(self.file(id)) {
            Ok(()) => Ok(true),
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(false),
            Err(err) => Err(err.into()),
        }
    }

    /// Takes in a ZIP file of OSV, in place of the data for its ecosystem.
    pub fn import(&self, mut zip: File, by: &str) -> Result<AdvisorySet> {
        static ONE_AT_A_TIME: Mutex<()> = Mutex::new(());
        let _turn = ONE_AT_A_TIME.lock().unwrap_or_else(PoisonError::into_inner);

        let mut hasher = Sha256::new();
        let mut part = vec![0; 1 << 20];
        loop {
            let read = zip.read(&mut part)?;
            if read == 0 {
                break;
            }
            hasher.update(&part[..read]);
        }
        let sha256 = hex::encode(hasher.finalize());
        zip.seek(SeekFrom::Start(0))?;

        create_folder(&self.folder)?;
        let work = tempfile::Builder::new()
            .prefix(".import-")
            .suffix(".db")
            .tempfile_in(&self.folder)?
            .into_temp_path();
        let mut set = write(zip, &work)?;
        set.sha256 = sha256;
        set.imported_by = by.to_string();
        if let Ok(Some(before)) = self.set(&set.ecosystem) {
            ensure!(
                before.newest <= set.newest,
                "this data is from {}, and the data that is here is newer, from {}. Remove that first if you want the older one",
                set.newest.date_naive(),
                before.newest.date_naive()
            );
        }
        let db = Connection::open(&work)?;
        db.execute(
            "INSERT INTO about (about) VALUES (?1)",
            [serde_json::to_string(&set)?],
        )?;
        db.close().map_err(|(_, err)| err)?;
        File::open(&work)?.sync_all()?;
        work.persist(self.file(&set.ecosystem))?;
        Ok(set)
    }

    /// Looks packages up. An error means that there is data that cannot be read.
    pub fn find(&self, components: &[SbomComponent], now: DateTime<Utc>) -> Result<Found> {
        let mut by_ecosystem: BTreeMap<String, Vec<SbomComponent>> = BTreeMap::new();
        for component in components {
            by_ecosystem
                .entry(component.ecosystem.to_ascii_lowercase())
                .or_default()
                .push(component.clone());
        }
        let mut found = Found::default();
        for (ecosystem, components) in by_ecosystem {
            let Some((_, name)) = ECOSYSTEMS.iter().find(|(id, _)| *id == ecosystem) else {
                continue;
            };
            let unreadable =
                || format!("the vulnerability data for {name} cannot be read. Import it again");
            let Some(set) = self.set(&ecosystem).with_context(unreadable)? else {
                found.missing.push(name);
                continue;
            };
            if set.is_old(now) {
                found.remarks.push(format!(
                    "The vulnerability data for {name} is from {}. Newer vulnerabilities are not known.",
                    set.newest.date_naive()
                ));
            }
            let advisories = self
                .about(&ecosystem, &components)
                .with_context(unreadable)?;
            found
                .findings
                .extend(OfflineVulnDb::new(advisories).match_components(&components));
        }
        Ok(found)
    }

    /// The advisories about these packages, whatever their versions.
    fn about(&self, ecosystem: &str, components: &[SbomComponent]) -> Result<Vec<VulnAdvisory>> {
        let Some(db) = self.open(ecosystem)? else {
            return Ok(Vec::new());
        };
        let mut by_package = db.prepare("SELECT advisory FROM advisories WHERE package = ?1")?;
        // Some JAR files say only `log4j-core`, without the group in front.
        let mut by_artifact = db.prepare("SELECT advisory FROM advisories WHERE artifact = ?1")?;
        let mut names: Vec<String> = components
            .iter()
            .map(|component| normalize_package_name(ecosystem, &component.name))
            .collect();
        names.sort_unstable();
        names.dedup();
        let mut advisories = Vec::new();
        for name in names {
            let is_artifact = ecosystem == "maven" && !name.contains('/');
            let query = if is_artifact {
                &mut by_artifact
            } else {
                &mut by_package
            };
            for row in query.query_map([&name], |row| row.get::<_, String>(0))? {
                advisories.push(serde_json::from_str(&row?)?);
            }
        }
        Ok(advisories)
    }
}

fn create_folder(folder: &Path) -> Result<()> {
    let mut builder = fs::DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    std::os::unix::fs::DirBuilderExt::mode(&mut builder, 0o700);
    builder
        .create(folder)
        .with_context(|| format!("could not create {}", folder.display()))
}

/// Writes the advisories of a ZIP file into a new database at `path`.
fn write(zip: File, path: &Path) -> Result<AdvisorySet> {
    let mut zip = zip::ZipArchive::new(std::io::BufReader::new(zip))
        .context("this is not a ZIP file, or it was damaged on the way")?;
    ensure!(zip.len() <= MAX_ENTRIES, "this has too many files in it");

    let mut db = Connection::open(path)?;
    // The file is thrown away if anything goes wrong, so nothing has to be safe before the end.
    db.execute_batch(
        "PRAGMA journal_mode = OFF; PRAGMA synchronous = OFF;
         CREATE TABLE about (about TEXT NOT NULL);
         CREATE TABLE advisories (ecosystem TEXT NOT NULL, package TEXT NOT NULL, artifact TEXT, advisory TEXT NOT NULL);",
    )?;
    let tx = db.transaction()?;
    let mut newest: Option<DateTime<Utc>> = None;
    let mut left = MAX_TOTAL_BYTES;
    let mut advisories: HashMap<String, u64> = HashMap::new();
    {
        let mut insert = tx.prepare(
            "INSERT INTO advisories (ecosystem, package, artifact, advisory) VALUES (?1, ?2, ?3, ?4)",
        )?;
        let mut json = Vec::new();
        for index in 0..zip.len() {
            let entry = zip.by_index(index)?;
            let name = entry.name()?.to_string();
            if !entry.is_file() || !name.ends_with(".json") {
                continue;
            }
            json.clear();
            entry
                .take(MAX_ENTRY_BYTES.min(left) + 1)
                .read_to_end(&mut json)
                .with_context(|| format!("{name:?} was damaged on the way"))?;
            let size = json.len() as u64;
            ensure!(size <= MAX_ENTRY_BYTES, "{name:?} is too large");
            ensure!(size <= left, "this is too large when it is unpacked");
            left -= size;
            let value: Value = serde_json::from_slice(&json)
                .with_context(|| format!("{name:?} is not an advisory of OSV"))?;
            let mut ecosystems: Vec<String> = Vec::new();
            for mut advisory in parse_osv_object(&value) {
                let ecosystem = normalize_osv_ecosystem(&advisory.ecosystem);
                let package = normalize_package_name(&ecosystem, &advisory.package);
                // Nobody sees them, and they take up most of the space.
                advisory.references = Vec::new();
                advisory.ecosystem.clone_from(&ecosystem);
                let artifact = package.rsplit_once('/').map(|(_, artifact)| artifact);
                insert.execute(params![
                    ecosystem,
                    package,
                    artifact,
                    serde_json::to_string(&advisory)?
                ])?;
                if !ecosystems.contains(&ecosystem) {
                    ecosystems.push(ecosystem);
                }
            }
            for ecosystem in ecosystems {
                *advisories.entry(ecosystem).or_default() += 1;
            }
            let modified = value.get("modified").and_then(Value::as_str);
            if let Some(modified) = modified.and_then(|m| DateTime::parse_from_rfc3339(m).ok()) {
                newest = newest.max(Some(modified.to_utc()));
            }
        }
    }

    // The file for one ecosystem has some advisories that are about packages of others too. Those are
    // not all that there are, so they must not take the place of the file for the other ecosystem.
    let Some((ecosystem, count)) = advisories.iter().max_by_key(|(_, count)| **count) else {
        bail!("there are no advisories of OSV in this file");
    };
    let others = advisories.iter().filter(|(other, _)| *other != ecosystem);
    let most_of_others = others.map(|(_, count)| *count).max().unwrap_or_default();
    ensure!(
        most_of_others <= count / 2,
        "this file is for several ecosystems. Import the file of each one by itself"
    );
    let Some((_, name)) = ECOSYSTEMS.iter().find(|(id, _)| id == ecosystem) else {
        let known: Vec<&str> = ECOSYSTEMS.iter().map(|(_, name)| *name).collect();
        bail!(
            "this file is for {ecosystem:?}. Gantry looks for packages of {}",
            known.join(", ")
        );
    };
    let newest = newest.context("the advisories do not say when they were changed")?;
    tx.execute("DELETE FROM advisories WHERE ecosystem <> ?1", [ecosystem])?;
    tx.execute_batch(
        "CREATE INDEX by_package ON advisories (package);
         CREATE INDEX by_artifact ON advisories (artifact) WHERE artifact IS NOT NULL;",
    )?;
    let packages: i64 = tx.query_row(
        "SELECT count(DISTINCT package) FROM advisories",
        [],
        |row| row.get(0),
    )?;
    tx.commit()?;
    db.close().map_err(|(_, err)| err)?;
    Ok(AdvisorySet {
        ecosystem: ecosystem.clone(),
        name: name.to_string(),
        advisories: *count,
        packages: packages.unsigned_abs(),
        newest,
        imported_at: Utc::now(),
        imported_by: String::new(),
        sha256: String::new(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    fn advisory(id: &str, ecosystem: &str, package: &str, fixed: &str, modified: &str) -> String {
        serde_json::json!({
            "id": id, "modified": modified, "summary": "Something bad",
            "affected": [{
                "package": { "ecosystem": ecosystem, "name": package },
                "ranges": [{ "type": "ECOSYSTEM", "events": [{ "introduced": "0" }, { "fixed": fixed }] }],
            }],
        })
        .to_string()
    }

    fn zip_of(files: &[(&str, String)]) -> File {
        let mut zip = zip::ZipWriter::new(tempfile::tempfile().unwrap());
        for (name, content) in files {
            zip.start_file(*name, zip::write::SimpleFileOptions::default())
                .unwrap();
            zip.write_all(content.as_bytes()).unwrap();
        }
        let mut file = zip.finish().unwrap();
        file.seek(SeekFrom::Start(0)).unwrap();
        file
    }

    fn component(ecosystem: &str, name: &str, version: &str) -> SbomComponent {
        SbomComponent {
            name: name.to_string(),
            version: version.to_string(),
            ecosystem: ecosystem.to_string(),
            purl: format!("pkg:{ecosystem}/{name}@{version}"),
            source_path: "x".to_string(),
            supplier: None,
        }
    }

    fn day(day: &str) -> DateTime<Utc> {
        format!("2026-12-{day}T00:00:00Z").parse().unwrap()
    }

    #[test]
    fn imported_advisories_are_found_by_package_and_version() {
        let folder = tempfile::tempdir().unwrap();
        let data = Advisories::new(folder.path().join("advisories"));
        let set = data
            .import(
                zip_of(&[
                    (
                        "A.json",
                        advisory("A", "PyPI", "Some_Package", "2.0", "2026-12-01T00:00:00Z"),
                    ),
                    (
                        "B.json",
                        advisory("B", "PyPI", "other", "9", "2026-12-20T00:00:00Z"),
                    ),
                    (
                        "C.json",
                        advisory("C", "npm", "elsewhere", "9", "2026-12-02T00:00:00Z"),
                    ),
                    ("README.txt", "no advisory".to_string()),
                ]),
                "alice",
            )
            .unwrap();
        assert_eq!(
            (set.ecosystem.as_str(), set.name.as_str()),
            ("pypi", "PyPI")
        );
        assert_eq!((set.advisories, set.packages), (2, 2));
        assert_eq!((set.newest, set.imported_by.as_str()), (day("20"), "alice"));
        assert_eq!(set.sha256.len(), 64);
        let sets = data.sets();
        assert_eq!(sets.len(), 1);
        assert_eq!(sets[0].2.as_ref().unwrap(), &set);

        let packages = [
            component("pypi", "some.package", "1.9"),
            component("pypi", "some-package", "2.0"),
            component("npm", "elsewhere", "1.0"),
        ];
        let found = data.find(&packages, day("28")).unwrap();
        let ids: Vec<&str> = found
            .findings
            .iter()
            .map(|f| f.advisory_id.as_str())
            .collect();
        assert_eq!(ids, ["A"]);
        assert_eq!(found.findings[0].fixed_version.as_deref(), Some("2.0"));
        // The one npm advisory in a file for PyPI does not count as the data for npm.
        assert_eq!(found.missing, ["npm"]);
        assert!(found.remarks.is_empty());

        let later = day("20") + chrono::Duration::days(31);
        let old = data.find(&packages[..1], later).unwrap();
        assert!(old.remarks[0].contains("is from 2026-12-20"));

        assert!(data.remove("pypi").unwrap());
        assert!(!data.remove("pypi").unwrap());
        assert!(!data.remove("../pypi").unwrap());
        assert!(data.sets().is_empty());
    }

    #[test]
    fn a_jar_without_a_group_is_found_by_its_artifact() {
        let folder = tempfile::tempdir().unwrap();
        let data = Advisories::new(folder.path().to_path_buf());
        let log4j = advisory(
            "L",
            "Maven",
            "org.example:log-core",
            "2.15",
            "2026-12-20T00:00:00Z",
        );
        data.import(zip_of(&[("L.json", log4j)]), "a").unwrap();
        for name in ["org.example/log-core", "org.example:log-core", "log-core"] {
            let found = data
                .find(&[component("maven", name, "2.14")], day("28"))
                .unwrap();
            assert_eq!(found.findings.len(), 1, "{name}");
        }
        let other = data.find(
            &[component("maven", "org.other/log-core", "2.14")],
            day("28"),
        );
        assert!(other.unwrap().findings.is_empty());
    }

    #[test]
    fn withdrawn_advisories_are_left_out() {
        let folder = tempfile::tempdir().unwrap();
        let data = Advisories::new(folder.path().to_path_buf());
        let kept = advisory("K", "npm", "kept", "2", "2026-12-20T00:00:00Z");
        let mut gone: Value =
            serde_json::from_str(&advisory("W", "npm", "gone", "2", "2026-12-20T00:00:00Z"))
                .unwrap();
        gone["withdrawn"] = "2026-12-21T00:00:00Z".into();
        let set = data
            .import(
                zip_of(&[("K.json", kept), ("W.json", gone.to_string())]),
                "a",
            )
            .unwrap();
        assert_eq!(set.advisories, 1);
        let found = data
            .find(&[component("npm", "gone", "1")], day("28"))
            .unwrap();
        assert!(found.findings.is_empty());
    }

    #[test]
    fn a_file_that_cannot_be_used_changes_nothing() {
        let folder = tempfile::tempdir().unwrap();
        let data = Advisories::new(folder.path().to_path_buf());
        let at = |day: &str| format!("2026-12-{day}T00:00:00Z");
        let set = data
            .import(
                zip_of(&[("A.json", advisory("A", "npm", "a", "2", &at("20")))]),
                "a",
            )
            .unwrap();

        let mut not_a_zip = tempfile::tempfile().unwrap();
        not_a_zip.write_all(b"[]").unwrap();
        not_a_zip.seek(SeekFrom::Start(0)).unwrap();
        let several = [
            ("A.json", advisory("A", "npm", "a", "2", &at("21"))),
            ("B.json", advisory("B", "PyPI", "b", "2", &at("21"))),
        ];
        let cases = [
            (not_a_zip, "not a ZIP file"),
            (zip_of(&[("a.txt", String::new())]), "no advisories"),
            (zip_of(&[("a.json", "{".to_string())]), "not an advisory"),
            (zip_of(&[("a.json", "{}".to_string())]), "no advisories"),
            (zip_of(&several), "several ecosystems"),
            (
                zip_of(&[("D.json", advisory("D", "Debian:12", "d", "2", &at("21")))]),
                "Gantry looks for",
            ),
            (
                zip_of(&[("O.json", advisory("O", "npm", "a", "2", &at("19")))]),
                "is newer",
            ),
        ];
        for (file, says) in cases {
            let err = format!("{:#}", data.import(file, "b").unwrap_err());
            assert!(err.contains(says), "{err}");
        }
        assert_eq!(data.sets()[0].2.as_ref().unwrap(), &set);
        assert_eq!(
            fs::read_dir(folder.path()).unwrap().count(),
            1,
            "nothing is left behind"
        );

        fs::write(folder.path().join("npm.db"), "damaged").unwrap();
        assert!(data.sets()[0].2.is_err());
        let err = data
            .find(&[component("npm", "a", "1")], day("28"))
            .unwrap_err();
        assert!(err.to_string().contains("for npm cannot be read"));
        // It can be repaired by importing it again.
        data.import(
            zip_of(&[("A.json", advisory("A", "npm", "a", "2", &at("20")))]),
            "a",
        )
        .unwrap();
        assert!(data.sets()[0].2.is_ok());
    }
}
