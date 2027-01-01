//! Files in which package managers write down exactly which packages a project uses.

use std::collections::BTreeSet;

use serde_json::Value;

/// A package: its ecosystem as `sbom_vuln` names it, its name, and its version.
pub(crate) type Package = (&'static str, String, String);

/// Which file this is, by its name in lower case with forward slashes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Lockfile {
    /// Poetry, uv, and PDM.
    Poetry,
    Uv,
    Pdm,
    Pipfile,
    /// What a wheel or a source distribution says about itself.
    PythonMetadata,
    Yarn,
    Pnpm,
    Bundler,
    NuGetLock,
    /// Next to a .NET program.
    DotNetDeps,
    NuGetConfig,
    Gradle,
}

impl Lockfile {
    pub(crate) fn from_path(path: &str) -> Option<Self> {
        let (folder, name) = path.rsplit_once('/').unwrap_or(("", path));
        Some(match name {
            "poetry.lock" => Self::Poetry,
            "uv.lock" => Self::Uv,
            "pdm.lock" => Self::Pdm,
            "pipfile.lock" => Self::Pipfile,
            "metadata" if folder.ends_with(".dist-info") => Self::PythonMetadata,
            "pkg-info" => Self::PythonMetadata,
            "yarn.lock" => Self::Yarn,
            "pnpm-lock.yaml" => Self::Pnpm,
            "gemfile.lock" | "gems.locked" => Self::Bundler,
            "packages.lock.json" => Self::NuGetLock,
            "packages.config" => Self::NuGetConfig,
            "gradle.lockfile" | "buildscript-gradle.lockfile" => Self::Gradle,
            name if name.ends_with(".deps.json") => Self::DotNetDeps,
            _ => return None,
        })
    }

    /// The packages in the file, up to `limit`, each once.
    pub(crate) fn packages(
        self,
        text: &str,
        limit: usize,
        incomplete: &mut bool,
        unfixed: &mut usize,
    ) -> Vec<Package> {
        let meaningful = || {
            text.lines()
                .filter(|l| !l.trim().is_empty() && !l.trim_start().starts_with('#'))
        };
        *incomplete |= match self {
            Self::Poetry | Self::Uv | Self::Pdm => !valid_toml(text, Some(self), unfixed),
            Self::PythonMetadata => python_metadata(text)
                .is_none_or(|(_, name, version)| name.is_empty() || version.is_empty()),
            Self::Pnpm => !valid_pnpm(text),
            Self::NuGetConfig => !valid_xml(text, "packages"),
            Self::Yarn => !valid_yarn(text),
            Self::Bundler => {
                let mut gems = false;
                let mut dependencies = false;
                let broken = meaningful().any(|line| {
                    if !balanced_quotes(line) {
                        return true;
                    }
                    if !line.starts_with(' ') {
                        gems = line.trim_end() == "GEM";
                        dependencies |= line.trim_end() == "DEPENDENCIES";
                    }
                    gems && line.strip_prefix("    ").is_some_and(|s| {
                        !s.starts_with(' ')
                            && !s
                                .trim_end()
                                .strip_suffix(')')
                                .is_some_and(|v| v.contains(" (") && !v.ends_with(" ("))
                    })
                });
                broken || !dependencies || !text.ends_with('\n')
            }
            Self::Gradle => meaningful().any(|line| {
                !line.starts_with("empty=")
                    && !line.split_once('=').is_some_and(|(key, _)| {
                        key.split(':').filter(|s| !s.is_empty()).count() == 3
                    })
            }),
            Self::Pipfile | Self::NuGetLock | Self::DotNetDeps => false,
        };
        let packages: Box<dyn Iterator<Item = Package> + '_> = match self {
            Self::Poetry | Self::Uv | Self::Pdm => Box::new(python_toml(text)),
            Self::Pipfile => Box::new(pipfile(text, incomplete, unfixed).into_iter()),
            Self::PythonMetadata => Box::new(python_metadata(text).into_iter()),
            Self::Yarn => Box::new(yarn(text)),
            Self::Pnpm => Box::new(pnpm(text, unfixed)),
            Self::Bundler => Box::new(bundler(text, unfixed)),
            Self::NuGetLock => Box::new(nuget_lock(text, incomplete).into_iter()),
            Self::DotNetDeps => Box::new(dotnet_deps(text, incomplete).into_iter()),
            Self::NuGetConfig => Box::new(nuget_config(text)),
            Self::Gradle => Box::new(gradle(text)),
        };
        let mut seen = BTreeSet::new();
        packages
            .filter(|(_, name, version)| !name.is_empty() && !version.is_empty())
            .filter(|package| seen.insert(package.clone()))
            .take(limit)
            .collect()
    }
}

/// Keep usable sections, but never interpret a decoding error as an empty inventory.
pub(crate) fn json_manifest(
    text: &str,
    fields: &[&str],
    arrays: bool,
    incomplete: &mut bool,
) -> Value {
    let Ok(doc) = serde_json::from_str::<Value>(text) else {
        *incomplete = true;
        return Value::Null;
    };
    *incomplete |= !doc.is_object()
        || fields.iter().filter_map(|key| doc.get(key)).any(|section| {
            if arrays {
                section
                    .as_array()
                    .is_none_or(|items| items.iter().any(|entry| !entry.is_object()))
            } else {
                !section.is_object()
            }
        });
    doc
}

pub(crate) fn valid_toml(text: &str, kind: Option<Lockfile>, unfixed: &mut usize) -> bool {
    let Ok(doc) = toml_edit::Document::parse(text) else {
        return false;
    };
    let root = doc.as_table();
    if kind == Some(Lockfile::Poetry)
        && (!text.ends_with('\n') || !root.get("metadata").is_some_and(toml_edit::Item::is_table))
    {
        return false;
    }
    let Some(packages) = root.get("package") else {
        return root.contains_key("version") || root.contains_key("metadata");
    };
    if packages.as_array().is_some_and(|a| a.is_empty()) {
        return true;
    }
    packages.as_array_of_tables().is_some_and(|tables| {
        tables.iter().all(|table| {
            let present = |key| {
                table
                    .get(key)
                    .and_then(toml_edit::Item::as_str)
                    .is_some_and(|s| !s.is_empty())
            };
            if !present("name") {
                return false;
            }
            if present("version") {
                return true;
            }
            // uv omits dynamic versions of local workspace projects.
            let local = kind == Some(Lockfile::Uv)
                && !table.contains_key("version")
                && table.get("source").is_some_and(|source| {
                    ["editable", "virtual", "directory"].iter().any(|key| {
                        source
                            .get(key)
                            .and_then(toml_edit::Item::as_str)
                            .is_some_and(|s| !s.is_empty())
                    })
                });
            *unfixed += usize::from(local);
            local
        })
    })
}

fn valid_pnpm(text: &str) -> bool {
    // Skipping values still makes the YAML reader walk the nested collections.
    // Bound that work first. Generated lock files use shallow indentation and flow
    // collections. Count brackets conservatively even in scalar text.
    const MAX_DEPTH: usize = 64;
    let mut flow = 0usize;
    for line in text.lines() {
        let content = line.trim_start();
        if content.is_empty() || content.starts_with('#') {
            continue;
        }
        if line.len() - content.len() > MAX_DEPTH {
            return false;
        }
        for byte in content.bytes() {
            match byte {
                b'[' | b'{' => flow += 1,
                b']' | b'}' => flow = flow.saturating_sub(1),
                _ => continue,
            }
            if flow > MAX_DEPTH {
                return false;
            }
        }
    }
    // Ignore values that are irrelevant to the version list.
    #[derive(serde::Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct Lock {
        lockfile_version: Option<serde::de::IgnoredAny>,
        packages: Option<std::collections::BTreeMap<String, serde::de::IgnoredAny>>,
        snapshots: Option<std::collections::BTreeMap<String, serde::de::IgnoredAny>>,
    }
    // pnpm may prepend a boot document to the project lock. Check both.
    use serde::Deserialize;
    let mut count = 0;
    for document in serde_yaml_ng::Deserializer::from_str(text) {
        count += 1;
        if count > 2
            || !Lock::deserialize(document).is_ok_and(|lock| {
                lock.lockfile_version.is_some()
                    || lock.packages.is_some()
                    || lock.snapshots.is_some()
            })
        {
            return false;
        }
    }
    count != 0
}

pub(crate) fn valid_xml(text: &str, root: &str) -> bool {
    use quick_xml::events::Event;
    let mut reader = quick_xml::Reader::from_str(text);
    let (mut depth, mut seen) = (0usize, false);
    loop {
        match reader.read_event() {
            Ok(event @ (Event::Start(_) | Event::Empty(_))) => {
                let (tag, open) = match event {
                    Event::Start(tag) => (tag, true),
                    Event::Empty(tag) => (tag, false),
                    _ => unreachable!(),
                };
                if depth == 0 {
                    if seen || tag.local_name().as_ref() != root {
                        return false;
                    }
                    seen = true;
                }
                if tag.attributes().any(|a| a.is_err()) {
                    return false;
                }
                depth += usize::from(open);
            }
            Ok(Event::End(_)) if depth > 0 => depth -= 1,
            Ok(Event::Text(t)) if depth == 0 && !t.as_ref().trim().is_empty() => return false,
            Ok(Event::Eof) => return seen && depth == 0,
            Err(_) | Ok(Event::End(_)) => return false,
            _ => {}
        }
    }
}

fn balanced_quotes(line: &str) -> bool {
    let mut quote = None;
    let mut escaped = false;
    for ch in line.chars() {
        if escaped {
            escaped = false;
        } else if Some(ch) == quote {
            quote = None;
        } else if ch == '\\' && quote == Some('"') {
            escaped = true;
        } else if quote.is_none() && matches!(ch, '"' | '\'') {
            quote = Some(ch);
        }
    }
    quote.is_none()
}

fn valid_yarn(text: &str) -> bool {
    if text.trim().is_empty() {
        return true;
    }
    if !text.ends_with('\n') {
        return false;
    }
    let mut needs_version = false;
    for line in text
        .lines()
        .filter(|l| !l.trim().is_empty() && !l.starts_with('#'))
    {
        // Quoted URLs and checksums can be cut short after a complete version.
        if !balanced_quotes(line) {
            return false;
        }
        if !line.starts_with(' ') {
            if needs_version || !line.trim_end().ends_with(':') {
                return false;
            }
            needs_version = line.trim() != "__metadata:";
            if needs_version && !line.contains('@') {
                return false;
            }
        } else if let Some(rest) = line.strip_prefix("  version") {
            let v = rest.trim_start_matches([':', ' ']).trim_end();
            if unquoted(v).is_empty() || v.starts_with(['"', '\'']) && !v.ends_with(&v[..1]) {
                return false;
            }
            needs_version = false;
        }
    }
    !needs_version
}

fn unquoted(text: &str) -> &str {
    text.trim().trim_matches(['"', '\''])
}

fn python_toml(text: &str) -> impl Iterator<Item = Package> + '_ {
    text.split("[[package]]").skip(1).filter_map(|block| {
        // Tables of the package itself follow, and have names and versions of their own.
        let own = block.split("\n[").next()?;
        let value = |wanted: &str| {
            own.lines().find_map(|line| {
                let (key, value) = line.split_once('=')?;
                (key.trim() == wanted).then(|| unquoted(value).to_string())
            })
        };
        Some(("pypi", value("name")?, value("version")?))
    })
}

fn pipfile(text: &str, incomplete: &mut bool, unfixed: &mut usize) -> Vec<Package> {
    let lock = json_manifest(text, &["default", "develop"], false, incomplete);
    ["default", "develop"]
        .into_iter()
        .filter_map(|section| lock.get(section)?.as_object())
        .flatten()
        .filter_map(|(name, package)| {
            let Some(version) = package.get("version").and_then(Value::as_str) else {
                // Local projects and VCS references need not have a version field.
                let reference = ["path", "file", "git", "hg", "svn", "bzr"]
                    .iter()
                    .any(|key| {
                        package
                            .get(key)
                            .and_then(Value::as_str)
                            .is_some_and(|v| !v.is_empty())
                    });
                *incomplete |= !reference;
                *unfixed += usize::from(reference);
                return None;
            };
            let version = version.trim_start_matches('=').to_string();
            *incomplete |= name.is_empty() || version.trim().is_empty();
            Some(("pypi", name.clone(), version))
        })
        .collect()
}

fn python_metadata(text: &str) -> Option<Package> {
    let headers = text.split("\n\n").next()?;
    let value = |wanted: &str| {
        headers.lines().find_map(|line| {
            let (key, value) = line.split_once(':')?;
            key.eq_ignore_ascii_case(wanted)
                .then(|| value.trim().to_string())
        })
    };
    Some(("pypi", value("Name")?, value("Version")?))
}

fn yarn(text: &str) -> impl Iterator<Item = Package> + '_ {
    let mut name: Option<String> = None;
    text.lines().filter_map(move |line| {
        if line.trim().is_empty() || line.starts_with('#') {
            return None;
        }
        if !line.starts_with(' ') {
            // `"@babel/core@^7.0.0", "@babel/core@npm:^7.1.0":`
            let first = unquoted(line.trim_end_matches(':').split(',').next()?);
            let at = first.get(1..)?.find('@')? + 1;
            // An alias: `"old-name@npm:real-name@^1.0"`.
            let target = first[at + 1..].strip_prefix("npm:").unwrap_or("");
            let is_alias = target.get(1..).is_some_and(|t| t.contains('@'));
            let real = target.rfind('@').filter(|_| is_alias);
            name = Some(match real {
                Some(end) => target[..end].to_string(),
                None => first[..at].to_string(),
            });
            return None;
        }
        // Dependencies are indented further.
        let rest = line.strip_prefix("  version")?;
        let version = unquoted(rest.trim_start_matches([':', ' ']));
        // Part of the project itself.
        let is_local = version == "0.0.0-use.local";
        let name = name.take().filter(|_| !is_local)?;
        Some(("npm", name, version.to_string()))
    })
}

fn pnpm<'a>(text: &'a str, unfixed: &'a mut usize) -> impl Iterator<Item = Package> + 'a {
    let mut references = BTreeSet::new();
    let mut is_packages = false;
    text.lines().filter_map(move |line| {
        if !line.starts_with(' ') && !line.trim().is_empty() {
            is_packages = line.trim_end() == "packages:" || line.trim_end() == "snapshots:";
            return None;
        }
        let key = line.strip_prefix("  ").filter(|l| !l.starts_with(' '))?;
        let key = key
            .trim_end()
            .strip_suffix(": {}")
            .or_else(|| key.trim_end().strip_suffix(':'))?;
        if !is_packages {
            return None;
        }
        // `/@scope/name@1.2.3(peer@4.5.6)`, and `/name/1.2.3_peer@4.5.6` in old versions.
        let key = unquoted(key);
        let key = key.strip_prefix('/').unwrap_or(key);
        let key = key.split('(').next()?;
        // Only the name of a package with a scope has a slash.
        let slashes = usize::from(key.starts_with('@'));
        let slash = key.match_indices('/').nth(slashes).map(|(i, _)| i);
        let at = key.get(1..).and_then(|rest| rest.find('@')).map(|i| i + 1);
        let separator = slash.into_iter().chain(at).min();
        if let Some(i) = separator {
            let version = key[i + 1..].split('_').next()?;
            if version.starts_with(|c: char| c.is_ascii_digit()) {
                return Some(("npm", key[..i].to_string(), version.to_string()));
            }
        }
        // A reference repeated in snapshots is still one dependency.
        *unfixed += usize::from(references.insert(key));
        None
    })
}

fn bundler<'a>(text: &'a str, unfixed: &'a mut usize) -> impl Iterator<Item = Package> + 'a {
    let mut section = "";
    text.lines().filter_map(move |line| {
        if !line.starts_with(' ') {
            section = line.trim_end();
        }
        // Exactly four spaces: what a gem needs is indented by six.
        let gem = line.strip_prefix("    ").filter(|l| !l.starts_with(' '))?;
        let (name, version) = gem.trim_end().strip_suffix(')')?.split_once(" (")?;
        // `1.2.3-x86_64-linux` is a build for one platform.
        let version = version.split('-').next()?;
        if matches!(section, "GIT" | "PATH") {
            *unfixed += 1;
        }
        (section == "GEM").then(|| ("rubygems", name.to_string(), version.to_string()))
    })
}

fn nuget_lock(text: &str, incomplete: &mut bool) -> Vec<Package> {
    let lock = json_manifest(text, &["dependencies"], false, incomplete);
    let frameworks = lock.get("dependencies").and_then(Value::as_object);
    *incomplete |= frameworks.is_some_and(|map| map.values().any(|v| !v.is_object()));
    frameworks
        .into_iter()
        .flat_map(|frameworks| frameworks.values())
        .filter_map(Value::as_object)
        .flatten()
        .filter_map(|(name, package)| {
            let Some(version) = package.get("resolved").and_then(Value::as_str) else {
                *incomplete |= package["type"] != "Project";
                return None;
            };
            *incomplete |= name.is_empty() || version.trim().is_empty();
            Some(("nuget", name.clone(), version.to_string()))
        })
        .collect()
}

fn dotnet_deps(text: &str, incomplete: &mut bool) -> Vec<Package> {
    let deps = json_manifest(text, &["libraries"], false, incomplete);
    let libraries = deps.get("libraries").and_then(Value::as_object);
    libraries
        .into_iter()
        .flatten()
        .filter_map(|(key, library)| {
            let kind = library.get("type").and_then(Value::as_str);
            *incomplete |= kind.is_none();
            if kind != Some("package") {
                return None;
            }
            let Some((name, version)) = key.split_once('/') else {
                *incomplete = true;
                return None;
            };
            *incomplete |= name.is_empty() || version.trim().is_empty();
            Some(("nuget", name.to_string(), version.to_string()))
        })
        .collect()
}

fn nuget_config(text: &str) -> impl Iterator<Item = Package> + '_ {
    text.split("<package ").skip(1).filter_map(|rest| {
        let tag = rest.split('>').next()?;
        let value = |attribute: &str| {
            let after = tag.split(&format!("{attribute}=\"")).nth(1)?;
            Some(after.split('"').next()?.to_string())
        };
        Some(("nuget", value("id")?, value("version")?))
    })
}

fn gradle(text: &str) -> impl Iterator<Item = Package> + '_ {
    text.lines().filter_map(|line| {
        let coordinates = line.split_once('=')?.0;
        let mut parts = coordinates.split(':');
        let (group, artifact, version) = (parts.next()?, parts.next()?, parts.next()?);
        Some(("maven", format!("{group}/{artifact}"), version.to_string()))
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn coverage_pnpm_limits_nesting_before_decoding() {
        let nested = format!(
            "packages:\n  'app@1.0': {}0{}\n",
            "[".repeat(80),
            "]".repeat(80)
        );
        assert!(!valid_pnpm(&nested));
        let blocks = (0..80)
            .map(|n| format!("{}child:\n", "  ".repeat(n + 1)))
            .collect::<String>();
        assert!(!valid_pnpm(&format!("packages:\n{blocks}")));
        assert!(valid_pnpm(
            "packages:\n  'app@1.0': {dependencies: {a: '1'}}\n"
        ));
    }

    #[test]
    fn packages_are_read_from_every_kind_of_file() {
        type Found = [(&'static str, &'static str, &'static str)];
        let cases: &[(&str, &str, &Found)] = &[
            (
                "app/poetry.lock",
                "[[package]]\nname = \"zope.interface\"\nversion = \"5.1\"\n\n[package.dependencies]\nname = \"x\"\n\n[[package]]\nname = \"idna\"\nversion = \"3.7\"\n\n[metadata]\n",
                &[("pypi", "zope.interface", "5.1"), ("pypi", "idna", "3.7")],
            ),
            (
                "pipfile.lock",
                r#"{"_meta": {}, "default": {"idna": {"version": "==3.7"}, "own": {"path": "."}}, "develop": {"six": {"version": "==1.16"}}}"#,
                &[("pypi", "idna", "3.7"), ("pypi", "six", "1.16")],
            ),
            (
                "idna-3.7.dist-info/metadata",
                "Metadata-Version: 2.1\nName: idna\nVersion: 3.7\n\nName: other\n",
                &[("pypi", "idna", "3.7")],
            ),
            (
                "yarn.lock",
                "# yarn lockfile v1\n\n\"@babel/core@^7.0.0\", \"@babel/core@^7.1.0\":\n  version \"7.24.0\"\n  dependencies:\n    version \"^1.0\"\n\nms@2.0.0:\n  version \"2.0.0\"\n\n\"old@npm:real@^1.0\":\n  version \"1.4.0\"\n",
                &[("npm", "@babel/core", "7.24.0"), ("npm", "ms", "2.0.0"), ("npm", "real", "1.4.0")],
            ),
            (
                "yarn.lock",
                "__metadata:\n  version: 8\n\n\"@babel/core@npm:^7.0.0\":\n  version: 7.24.0\n  resolution: \"@babel/core@npm:7.24.0\"\n\n\"own@workspace:.\":\n  version: 0.0.0-use.local\n",
                &[("npm", "@babel/core", "7.24.0")],
            ),
            (
                "pnpm-lock.yaml",
                "lockfileVersion: '9.0'\nimporters:\n  .:\n    dependencies:\npackages:\n\n  '@babel/core@7.24.0':\n    resolution: {}\n\n  ms@2.0.0:\n    resolution: {}\nsnapshots:\n\n  '@babel/core@7.24.0(ms@2.0.0)':\n    dependencies:\n      ms: 2.0.0\n\n  ms@2.0.0: {}\n",
                &[("npm", "@babel/core", "7.24.0"), ("npm", "ms", "2.0.0")],
            ),
            (
                "pnpm-lock.yaml",
                "packages:\n\n  /@babel/core/7.24.0:\n    dev: true\n\n  /ms/2.0.0_react@18.0.0:\n    dev: true\n\n  /vue@3.4.0(ms@2.0.0):\n    dev: true\n\n  /string_decoder/1.1.1:\n    dev: true\n\n  '@types/babel__core@7.20.5':\n    dev: true\n",
                &[("npm", "@babel/core", "7.24.0"), ("npm", "ms", "2.0.0"), ("npm", "vue", "3.4.0"), ("npm", "string_decoder", "1.1.1"), ("npm", "@types/babel__core", "7.20.5")],
            ),
            (
                "gemfile.lock",
                "GIT\n  remote: x\n  specs:\n    own (0.1)\n\nGEM\n  remote: https://rubygems.org/\n  specs:\n    rack (2.2.3)\n    nokogiri (1.15.0-x86_64-linux)\n      racc (~> 1.4)\n\nDEPENDENCIES\n  rack\n",
                &[("rubygems", "rack", "2.2.3"), ("rubygems", "nokogiri", "1.15.0")],
            ),
            (
                "packages.lock.json",
                r#"{"version": 1, "dependencies": {"net8.0": {"Newtonsoft.Json": {"type": "Direct", "resolved": "12.0.1"}, "Own": {"type": "Project"}}}}"#,
                &[("nuget", "Newtonsoft.Json", "12.0.1")],
            ),
            (
                "bin/app.deps.json",
                r#"{"libraries": {"App/1.0.0": {"type": "project"}, "Newtonsoft.Json/12.0.1": {"type": "package"}}}"#,
                &[("nuget", "Newtonsoft.Json", "12.0.1")],
            ),
            (
                "packages.config",
                "<packages>\n  <package id=\"jQuery\" version=\"3.4.1\" targetFramework=\"net48\" />\n</packages>",
                &[("nuget", "jQuery", "3.4.1")],
            ),
            (
                "gradle.lockfile",
                "# comment\norg.apache.logging.log4j:log4j-core:2.14.1=runtimeClasspath\nempty=annotationProcessor\n",
                &[("maven", "org.apache.logging.log4j/log4j-core", "2.14.1")],
            ),
        ];
        for (path, text, expected) in cases {
            let file = Lockfile::from_path(path).unwrap();
            let mut incomplete = false;
            let found = file.packages(text, 100, &mut incomplete, &mut 0);
            assert!(!incomplete, "{path}");
            let found: Vec<_> = found
                .iter()
                .map(|(e, n, v)| (*e, n.as_str(), v.as_str()))
                .collect();
            assert_eq!(&found, expected, "{path}");
            assert_eq!(file.packages(text, 1, &mut false, &mut 0).len(), 1);
        }
        assert_eq!(Lockfile::from_path("docs/metadata"), None);
    }

    #[test]
    fn a_damaged_file_gives_nothing_and_does_not_fail() {
        let texts = [
            "",
            "\n",
            "@",
            "@:",
            "\"\":",
            "  version",
            "packages:\n  /:\n  @:\n  é:\n  '@é/1':\n  /_:\n  a_b@1:",
            "[[package]]",
            "[[package]]\nname",
            "GEM\n     (\n    x (\n    x ()",
            "<package ",
            "<package id=\"",
            "{\"dependencies\": 1}",
            "{\"libraries\": {\"a\": {\"type\": \"package\"}}}",
            "::=",
            "é@é@é:\n  version é",
        ];
        for text in texts {
            for name in [
                "uv.lock",
                "pipfile.lock",
                "pkg-info",
                "yarn.lock",
                "pnpm-lock.yaml",
                "gemfile.lock",
                "packages.lock.json",
                "a.deps.json",
                "packages.config",
                "gradle.lockfile",
            ] {
                let packages = Lockfile::from_path(name)
                    .unwrap()
                    .packages(text, 10, &mut false, &mut 0);
                assert!(packages.len() < 2, "{name}: {packages:?}");
            }
        }
    }
}
