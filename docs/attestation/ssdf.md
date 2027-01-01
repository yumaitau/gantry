# NIST SP 800-218, Secure Software Development Framework, version 1.1

What Gantry does for each, as of 2026-12-31. The makers of Gantry. Nobody outside has checked it. See [the statement](README.md).

| Yes | Partly | No | Does not apply |
| :---: | :---: | :---: | :---: |
| 19 | 21 | 2 | 0 |

The words of the practices are from [the source](https://csrc.nist.gov/pubs/sp/800/218/final), shortened.

| Number | Practice | Gantry | How, and where to see it | What is missing |
| :--- | :--- | :--- | :--- | :--- |
| PO.1.1 | Security requirements for the places where software is developed are written down | Partly | Rules for contributions, pinned tools, and what CI may do are in the repository. [CONTRIBUTING.md](../../CONTRIBUTING.md), [ci.yml](../../.github/workflows/ci.yml) | No written requirements for the computers of developers. |
| PO.1.2 | Security requirements for the software are written down | Yes | Threat model with what must always hold, the ISM matrix, and claims with their limits. [THREAT_MODEL.md](../../THREAT_MODEL.md), [ISM_CONTROLS_MATRIX.md](../../docs/ISM_CONTROLS_MATRIX.md), [SECURITY_ASSURANCE.md](../../docs/SECURITY_ASSURANCE.md) |  |
| PO.1.3 | Requirements are passed on to makers of components | Partly | Libraries have to meet rules for licence, source, and known weaknesses, or CI fails, and there is no release. [deny.toml](../../deny.toml) | Open-source authors have no contract with us. |
| PO.2.1 | Roles are defined | Partly | One maintainer owns all code and decides. [CODEOWNERS](../../.github/CODEOWNERS), [SECURITY.md](../../SECURITY.md) | One person holds all roles. Nobody stands in. |
| PO.2.2 | People are trained for their role | **No** |  | No record of training. |
| PO.2.3 | Management commits to secure development | Partly | Times for answers to reports are public. [SECURITY.md](../../SECURITY.md) | No signed policy. The statement in this folder is one once it is signed. |
| PO.3.1 | Tools are chosen | Yes | The same tools run for every change. [ci.yml](../../.github/workflows/ci.yml) |  |
| PO.3.2 | Tools are used and kept in a secure way | Partly | GitHub Actions are pinned to a commit, and base images to their content. Dependabot proposes updates. [ci.yml](../../.github/workflows/ci.yml), [dependabot.yml](../../.github/dependabot.yml), [Dockerfile](../../Dockerfile) | Three jobs of CI have rights to sign that they do not need. |
| PO.3.3 | Tools leave evidence | Yes | Logs of each run, a list of components, and a signed record of the build. [ci.yml](../../.github/workflows/ci.yml), [release.yml](../../.github/workflows/release.yml) |  |
| PO.4.1 | There are criteria for security checks | Yes | No warnings from the linter, all tests, proofs, no known weakness above the limits, and the sandbox has to hold. A release needs all of that. [ci.yml](../../.github/workflows/ci.yml), [release.yml](../../.github/workflows/release.yml) |  |
| PO.4.2 | Data for these criteria is collected | Partly | Results of each run are kept by GitHub. [ci.yml](../../.github/workflows/ci.yml) | No figures over time. |
| PO.5.1 | Development, build, and test are separate and protected | Partly | Each build and test in CI runs on a fresh machine without secrets of ours. Releases are signed without a stored key. [ci.yml](../../.github/workflows/ci.yml), [release.yml](../../.github/workflows/release.yml) | The rules of GitHub that protect the main branch are not turned on. |
| PO.5.2 | Computers of developers are hardened | **No** |  | Not shown. |
| PS.1.1 | Code is protected from change by others | Partly | Few accounts can write. GitHub looks for secrets and refuses pushes with them. [CODEOWNERS](../../.github/CODEOWNERS) | The main branch is not protected by a rule, and commits are not signed. |
| PS.2.1 | Whoever gets the software can check it | Yes | Signed checksums and images, with steps, also without a network. [RELEASES.md](../../docs/RELEASES.md), [LINUX_AND_OFFLINE.md](../../docs/LINUX_AND_OFFLINE.md) |  |
| PS.3.1 | Each release is archived | Partly | Source, files, and signatures stay with GitHub. [release.yml](../../.github/workflows/release.yml) | No copy elsewhere. |
| PS.3.2 | Where each release came from is recorded | Yes | List of components (CycloneDX) and record of the build (SLSA). [release.yml](../../.github/workflows/release.yml), [RELEASES.md](../../docs/RELEASES.md) |  |
| PW.1.1 | Risks are modelled | Yes | Attackers, boundaries, and abuse cases, with the tests that cover them. A model for clients too. [THREAT_MODEL.md](../../THREAT_MODEL.md), [03-threat-model.md](../../docs/client/03-threat-model.md) |  |
| PW.1.2 | Requirements, risks, and design decisions are recorded | Partly | In the changelog, the threat model, and the messages of commits. [CHANGELOG.md](../../CHANGELOG.md), [THREAT_MODEL.md](../../docs/THREAT_MODEL.md) | No separate records of decisions. |
| PW.1.3 | Standard security features are used | Partly | TLS, WebAuthn, Argon2id, and the check of signed tokens come from known libraries. [Cargo.toml](../../Cargo.toml) | Gantry uses saml-rs for Entra ID SAML. The codes of authenticator apps are our own code. |
| PW.2.1 | Somebody who did not design it reviews the design | Partly | Changes to security are reviewed by separate AI reviewers with the task to break them. What they find is corrected and tested. [RELEASE_EVIDENCE.md](../../docs/RELEASE_EVIDENCE.md) | No second person, and nobody from outside. |
| PW.4.1 | Well-made components are used | Yes | Reasons for the choice of important libraries are written down. Only the official registry is allowed, and one library with our changes, in vendor/. [deny.toml](../../deny.toml), [ARCHITECTURE.md](../../docs/ARCHITECTURE.md) |  |
| PW.4.2 | Own components are made and kept in the same way | Yes | All of them are in this repository, under the same checks. [ci.yml](../../.github/workflows/ci.yml) |  |
| PW.4.4 | Components are checked all the time | Partly | For known weaknesses with each change and by Dependabot. Versions are locked with their hashes. [Cargo.lock](../../Cargo.lock), [package-lock.json](../../frontend/package-lock.json), [ci.yml](../../.github/workflows/ci.yml) | Their code is not read as a rule. Two are not maintained any more: chrono and unsafe-libyaml. |
| PW.5.1 | Code follows secure practices | Yes | Rust, with few unsafe lines. Warnings of the linter fail CI, and there is no release without it. [CONTRIBUTING.md](../../CONTRIBUTING.md), [ci.yml](../../.github/workflows/ci.yml) |  |
| PW.6.1 | Compilers with security features are used | Yes | Current Rust, which checks access to memory and makes position-independent programs. [Dockerfile](../../Dockerfile) |  |
| PW.6.2 | These features are configured | Partly | Standard settings for releases. [Dockerfile](../../Dockerfile) | No written decision on each setting. Builds are not the same byte for byte. |
| PW.7.1 | It is decided how code is reviewed and analysed | Partly | The template for changes asks for the checks. [PULL_REQUEST_TEMPLATE.md](../../.github/PULL_REQUEST_TEMPLATE.md) | Changes by the maintainer go to the main branch without one. |
| PW.7.2 | Code is reviewed and analysed | Partly | Linter for each change, AI reviewers for changes to security, and proofs of eight rules. [ASSURANCE.md](../../docs/ASSURANCE.md), [ci.yml](../../.github/workflows/ci.yml) | No second person reads each change. No analysis tool such as CodeQL. |
| PW.8.1 | It is decided how the software is tested | Yes | What is proved, tested, and trusted is written down. [ASSURANCE.md](../../docs/ASSURANCE.md) |  |
| PW.8.2 | The software is tested for weaknesses | Yes | More than 1,100 tests, 28 fuzzers, attempts to break out of the sandbox, and real files from other programs. [ASSURANCE_MATRIX.md](../../docs/ASSURANCE_MATRIX.md), [fuzz_targets](../../fuzz/fuzz_targets), [ACCEPTANCE_TEST.md](../../docs/ACCEPTANCE_TEST.md) | Fuzzers and browser tests are run by hand. No outside penetration test. |
| PW.9.1 | The secure default settings are defined | Yes | Without settings, Gantry has no default password, uses the sandbox, and holds what it cannot check. [ENTERPRISE_READINESS_AUDIT.md](../../docs/ENTERPRISE_READINESS_AUDIT.md), [ADMIN_GUIDE.md](../../docs/ADMIN_GUIDE.md) |  |
| PW.9.2 | They are used, and explained to administrators | Yes | Every setting has its default and what it does. A test fails if one is missing. [CONFIGURATION.md](../../docs/reference/CONFIGURATION.md), [documented_settings.rs](../../crates/gantry-server/tests/documented_settings.rs) |  |
| RV.1.1 | News about weaknesses is collected | Partly | Dependabot, databases for Rust and npm, and reports by mail. [SECURITY.md](../../SECURITY.md), [dependabot.yml](../../.github/dependabot.yml) | Private reports on GitHub are not turned on yet. |
| RV.1.2 | The code is searched for weaknesses | Yes | Reviews, fuzzers, and comparisons with real files. The findings are listed. [THREAT_MODEL.md](../../docs/THREAT_MODEL.md), [fuzz_targets](../../fuzz/fuzz_targets) |  |
| RV.1.3 | There is a policy for reports | Yes | How to report, how fast we answer, and what is covered. [SECURITY.md](../../SECURITY.md) |  |
| RV.2.1 | Each weakness is assessed | Yes | Within five working days, by what an attacker gains. [SECURITY.md](../../SECURITY.md) |  |
| RV.2.2 | Weaknesses are fixed and made known | Partly | Fixes come with a test and are in the changelog. [CHANGELOG.md](../../CHANGELOG.md) | No promised time for a fix by severity. No advisories were published so far. |
| RV.3.1 | Causes are analysed | Partly | For findings in the threat model. [THREAT_MODEL.md](../../docs/THREAT_MODEL.md) | Not for each one. |
| RV.3.2 | Patterns in causes are looked for | Partly | Limits, answers of processes, and names of files got one common solution each. [THREAT_MODEL.md](../../docs/THREAT_MODEL.md) | No regular review. |
| RV.3.3 | The software is searched for the same kind | Yes | Tests go through all ways in, not only the one with the fault. [ASSURANCE_MATRIX.md](../../docs/ASSURANCE_MATRIX.md) |  |
| RV.3.4 | The way of working is improved | Partly | New checks in CI after faults, such as attempts to break out of the sandbox. [ci.yml](../../.github/workflows/ci.yml) | Not recorded as such. |

<!-- Written by scripts/attestation.py from practices.json. -->
