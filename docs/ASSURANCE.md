# Gantry Formal Assurance Ledger (PDD Kit / Verus)

> What this means for a buyer, and what else there is, is in [Security assurance](SECURITY_ASSURANCE.md).

> The functions in the table below are part of Gantry's Rust code, and what the table says about them is proved for every input by [Verus](https://github.com/verus-lang/verus) via [PDD Kit](https://github.com/githubnext/pdd-kit). The proofs use no shortcuts (`assume`, `admit`, `assume_termination`), and a script compares what is proved with what is built. CI proves them again for each pull request to `main` and each push to it, in the `formal_verification` job of [`.github/workflows/ci.yml`](../.github/workflows/ci.yml). A failure does not lock the main branch, but there is no release without it.
>
> These are small functions. **Most of Gantry is tested, and not proved.** Three of the functions are proved, but the server does not decide with them: the table says which.

---

## 1. High-Assurance Attestation Matrix

The functions in these **eight** groups are proved with **zero `external_body` assumptions, zero `assume`/`admit`, and `trust account: justified`** across four workspace crates (see [`docs/ISM_CONTROLS_MATRIX.md`](ISM_CONTROLS_MATRIX.md) for direct ASD ISM / PSPF / ACSC CDS control traceability):

| # | Security Control | Crate & Source | Verified Production Functions | Machine-Checked Theorems (`proof fn`) | Refuted examples (`pdd_refute`) | Control Alignment |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| **A1** | **Bell-LaPadula Classification Lattice, Row-Level ACL Equivalence & Outbound Egress Guardrail** | `gantry-markings`<br>`crates/gantry-markings/src/engine.rs`<br>(called by `ClassificationEngine` & `gantry-services/src/external_intel.rs`) | `is_valid_level_number`<br>`parts_is_accessible`<br>`parts_dominates`<br>`AccessControlParts::grants_access_to` (only tests call it; the database decides with `parts_is_accessible`)<br>`parts_restricted_for_egress` | `lemma_level_sentinels_outside_valid_range`<br>`lemma_dominates_reflexive`<br>`lemma_dominates_transitive`<br>`lemma_dominates_implies_access_monotonicity`<br>`lemma_access_control_matches_parts`<br>`lemma_egress_block_monotone_under_dominance` | `null_level_accepted`<br>`lower_level_granted_access`<br>`unrestricted_dominates_restricted`<br>`acl_grants_below_level`<br>`tlp_red_allowed_egress` | TLP 2.0 & AU PSPF/ISM clearance isolation, no unauthorized egress (`TLP:RED` / `PROTECTED`+) |
| **A2** | **Separation of Duties (SoD) & N-of-M Quorum Release Bounds** | `gantry-models`<br>`crates/gantry-models/src/transfer.rs`<br>(called by `check_separation_of_duties` & `TransferQuarantineItem::effective_required_approvals`) | `ascii_eq_ignore_case_bytes`<br>`identities_satisfy_sod_bytes`<br>`clamp_required_approvals`<br>`quorum_satisfied` (not called by the server, which compares the number itself) | `lemma_clamped_quorum_in_bounds`<br>`lemma_zero_approvals_never_satisfies_quorum`<br>`lemma_sod_irreflexive`<br>`lemma_sod_symmetric` | `zero_approvals_satisfies_quorum`<br>`sod_allows_self_approval` | Cross-domain release SoD (no self-approval across ASCII case variants) & non-zero quorum floor (`1..=10`) |
| **A3** | **Content-Addressed Filestore Path-Traversal Confinement** | `gantry-store`<br>`crates/gantry-store/src/filestore.rs`<br>(called by `LocalFileStore::shard_path` & `is_sharded_sha256`) | `is_safe_filestore_key_bytes`<br>`is_sha256_hex_bytes` | `lemma_safe_key_forbids_path_separators_and_nul`<br>`lemma_sha256_hex_is_always_safe_key` | `traversal_key_accepted`<br>`dot_key_accepted`<br>`short_sha256_accepted` | Local filesystem confinement (no `/`, `\`, NUL, `.`, or `..` traversal; safe 4-level SHA-256 sharding) |
| **A4** | **Cross-Domain Directional Transfer Gate & Fail-Closed Release Policy** | `gantry-core`<br>`crates/gantry-core/src/directional.rs`<br>(called by `evaluate_directional_transfer`) | `classify_transfer_direction`<br>`evaluate_directional_gate` | `lemma_incomparable_markings_governed_as_high_to_low`<br>`lemma_directional_gate_fail_closed` | `incomparable_allowed_when_h2l_blocked`<br>`cdr_bypass_allowed` | Fail-closed low-to-high / high-to-low / lateral / incomparable-caveat transfer gating (CDR, DLP, ceiling, human approval) |
| **A5** | **SSRF Blocklist for IPv4 and IPv6** | `gantry-core`<br>`crates/gantry-core/src/directional.rs`<br>(called by `is_forbidden_callback_ip` & `gantry-core/src/sinks.rs`) | `is_forbidden_ipv4_octets`<br>`is_forbidden_ipv6_segments` | `lemma_ssrf_blocks_cloud_metadata_private_and_loopback` | `imds_ipv4_permitted`<br>`ipv4_mapped_loopback_permitted` | Outbound SSRF protection across all $2^{32}$ IPv4 and $2^{128}$ IPv6 addresses (cloud IMDS, RFC 1918, loopback, ULA, IPv4-mapped, NAT64, Teredo). Some special ranges in `2001::/23` that no server uses are not in it. Used where only public servers make sense: Microsoft Defender and the addresses of identity providers that are given as numbers |
| **A6** | **Archive Zip-Slip & Traversal Path Confinement** | `gantry-models`<br>`crates/gantry-models/src/transfer.rs`<br>(called by `gantry-services/src/cdr/mod.rs::is_zip_slip_path`) | `is_zip_slip_path_bytes` | `lemma_accepted_archive_path_is_confined` | `zip_slip_traversal_accepted`<br>`zip_slip_absolute_accepted`<br>`zip_slip_drive_accepted` | Safe nested archive inspection & CDR extraction (blocks `..` segments, leading `/`/`\`, Windows drive letters `C:`, NUL, and control chars) |
| **A7** | **Tamper-Evident Audit Chain Verifier** | `gantry-store`<br>`crates/gantry-store/src/filestore.rs`<br>(called by `gantry-store/src/datastore.rs::verify_audit_chain`) | `audit_chain_step_valid_bytes` | `lemma_audit_step_rejects_non_monotonic_id`<br>`lemma_audit_step_rejects_prev_hash_mismatch`<br>`lemma_audit_step_rejects_payload_hash_tamper` | `reordered_audit_id_verified`<br>`broken_audit_prev_hash_verified`<br>`tampered_audit_hash_verified` | Tamper-evident audit log (strict monotonic IDs, unbroken `prev_hash` linkage, exact SHA-256 payload hash match) |
| **A8** | **One-Way Data-Diode UDP/FEC Frame & Index Bounds** | `gantry-core`<br>`crates/gantry-core/src/directional.rs`<br>(called by `gantry-core/src/diode.rs::receive_diode_bundle_udp_fec`, a function of the library that **the server does not use yet**) | `validate_diode_fec_frame_header` | `lemma_valid_diode_fec_frame_slice_in_bounds`<br>`lemma_valid_diode_fec_frame_index_bounded` | `diode_truncated_frame_accepted`<br>`diode_oob_parity_idx_accepted` | Memory-safe air-gap UDP/FEC packet reassembly (rules out out-of-bounds payload slicing, overflowed chunk/parity indices, and zero-group DoS) |

---

## 2. What Is Proved, in Words

The four crates also contain 19 positive examples (`spot_` tests) and 22 deliberately false assertions (`pdd_refute`). The last column of examples in Section 1 uses the configuration names from the source. The trust gate checks the positive examples and records `refuted` for each false assertion that Verus rejects. These examples check the specifications. They do not count as additional production guarantees.

- **A1 (Classification Lattice & Egress):**
  - Sentinel levels (`NULL_LVL = 0`, `INVALID_LVL = 10_001`) can never pass level validation (`[1, 10_000]`).
  - Document dominance is reflexive and transitive, and satisfies **Bell-LaPadula access monotonicity**: for *every* user clearance `u` and *every* pair of classifications `(dom, sub)`, if `dom` dominates `sub` and `u` can read `dom`, then `u` is mathematically guaranteed to be able to read `sub` (upgrading never widens access).
  - The database decides about access to rows with `parts_is_accessible`. `AccessControlParts::grants_access_to`, which is for a database that has to do that by itself, is proved to give the same answer, but only tests call it.
  - Outbound egress restriction (`parts_restricted_for_egress`) is **monotone under dominance**: raising a level, adding a required caveat, or narrowing dissemination groups can never escape an outbound egress block.
- **A2 (Separation of Duties & Quorum):**
  - Clamped quorum requirements always lie in `1..=MAX_REQUIRED_APPROVALS` (`1..=10`), and **0 collected approvals can never satisfy any quorum**, even if a policy stored `required_approvals = 0`. The server uses the first of these, the clamp from 1 to 10. It compares the number of approvals with that in ordinary code with tests, not with the proved `quorum_satisfied`.
  - No identity can ever approve its own transfer across any ASCII case variation (`"Alice"` vs `"alice"`), empty identities always fail closed, and SoD is symmetric.
- **A3 (Filestore Path Confinement):**
  - Every key accepted by `is_safe_filestore_key_bytes` is non-empty, is never `"."`, contains zero `".."` sequences anywhere, and contains only ASCII `[A-Za-z0-9_.-]` — mathematically ruling out `/`, `\`, and NUL bytes.
  - Every accepted 64-byte SHA-256 hex digest is automatically a safe filestore key with 4 in-bounds ASCII shard prefix bytes.
- **A4 (Directional Cross-Domain Gate):**
  - Incomparable security markings (`!src_dominates_dst && !dst_dominates_src`) unconditionally classify as `HighToLow` and inherit high-to-low block and human-approval gates.
  - `lemma_directional_gate_fail_closed` covers the classification ceiling, mandatory cleaning and DLP. If any of these checks blocks the transfer, `allowed` is false. The direction check follows from the verified contract of `evaluate_directional_gate`. Its specification requires `blocked_by_direction` to be false for a transfer to pass.
- **A5 (SSRF IPv4/IPv6 Blocklist):**
  - Across all $2^{32}$ IPv4 addresses and all $2^{128}$ IPv6 addresses, AWS/GCP/Azure IMDS (`169.254.169.254`), Alibaba IMDS (`100.100.100.200`), AWS IPv6 IMDS (`fd00:ec2::254`), all RFC 1918 private ranges, loopback (`127/8`, `::1`), link-local, ULA, multicast, reserved, IPv4-mapped (`::ffff:0:0/96`), IPv4-compatible (`::/96`), IPv4-translated, NAT64, Teredo, 6to4, and documentation ranges unconditionally return `true` (blocked).
  - **It does not cover transfer webhooks.** They may go to private addresses, because an administrator has to list each host in `GANTRY_CALLBACK_ALLOWED_HOSTS`. Loopback, link-local, and cloud metadata addresses are refused there by ordinary code with tests (`is_no_callback_address`), not by a proof.
- **A6 (Archive Zip-Slip Confinement):**
  - Every archive entry path accepted as safe (`!is_zip_slip_path_bytes`) is non-empty, contains zero NUL or ASCII control bytes, has no leading `/` or `\`, has no Windows drive-letter prefix (`C:`) or `:` separator, and contains zero `..` traversal components across both `/` and `\` delimiters (including trailing slashes).
- **A7 (Tamper-Evident Audit Chain Verifier):**
  - Every step accepted by `audit_chain_step_valid_bytes` strictly enforces monotonic row IDs (`entry_id > prev_id`), exact 64-byte SHA-256 `prev_hash` linkage (`entry_prev_hash == expected_prev_hash`), and exact 64-byte SHA-256 payload digest match (`entry_hash == computed_hash`).
  - **It does not say that entries are missing at the end.** What is left after the last ones were deleted is still a whole chain, and somebody who controls the server can compute a new one. Send the entries to another server (`GANTRY_SIEM_AUDIT_EVENTS`), and compare the number and the hash of the last one.
- **A8 (One-Way Data-Diode UDP/FEC Frame Bounds):**
  - This is about a function of the library. The server does not receive files over UDP yet, and frames of an older format are checked by ordinary code.
  - Every UDP/FEC frame accepted by `validate_diode_fec_frame_header` satisfies strict header/slice safety (`header_len + payload_len <= frame_len`), non-zero `total_chunks` and `group_size`, valid `total_groups`, bounded data chunk index (`chunk_idx < total_chunks`), and bounded FEC parity group index (`group_idx < total_groups`).

---

## 3. Assurance Boundaries: Proved vs. Tested vs. Trusted

A formal proof covers only the properties stated in its specification under its stated trust base.

| Status | Scope | Evidence |
| :--- | :--- | :--- |
| **Proved** | The contracts and lemmas in groups A1–A8 across four crates. The trust report lists both checked and trusted functions. Its totals are not counts of proved properties. | `pdd-kit tool verus trust --crate crates/<crate>` and `node .github/pdd-kit/trust-gate.mjs verus --crate crates/<crate>` in CI. |
| **Tested** | String classification parsing/formatting, SQLite datastore queries, Axum HTTP/WS/MCP/ICAP/SMTP handlers, Argon2id/TOTP auth, 100-file synthetic inert corpus across Direct CDR (Pass-1 + Pass-2 idempotency) & Low-to-High / High-to-Low Cross-Domain Transfers (SoD, 3-of-N quorum, Diode, Watched Folders, API Key ACLs, Ed25519 receipts, hash-chained audit logs), **1,600-case deterministic adversarial mutation fuzzer + 28 `libFuzzer` targets (`fuzz/`)**, **External Validator Oracle** (`qpdf`, `pdftoppm` visual fidelity, `exiftool`, `olevba`, `xmllint`, Pillow), **real mTLS HTTPS + ICAPS TLS 1.3** (positive & rogue-CA certs), **two-node air-gap UDP/FEC diode with packet loss & tamper rejection**, **24-way resource-bomb storm + `SIGKILL` WAL crash durability**, live `--cdr-worker` Linux `seccomp-bpf` sandbox & `SIGSYS` probes, live **Squid Proxy -> Gantry ICAP** interop, AES-256-GCM at-rest encryption + `0600` KMS file custody, live SMTP relay, Structured Data Guard, and Playwright browser UI E2E. | `cargo test --workspace`, `./scripts/run-assurance-suite.sh --strict --with-ui`, `./scripts/generate-assurance-bundle.sh`, `docker-compose.assurance.yml` (`--profile av`, `--profile interop`, `--profile oracle`), and `.github/workflows/ci.yml`. |
| **Trusted** | Rust compiler (`rustc`), Verus & Z3 solver, standard library (`vstd` specs), SQLite, `serde` wire serialization wrappers outside `verus!`, explicit `// TRUSTED:`-annotated runtime plumbing (`thiserror` `From` conversions, Tokio/file `Drop` guards, redacted `Debug` on `AgencySigningKey`), DNS resolution & TLS stack (`reqwest`/`rustls`/`aws-lc-rs`, optional `--features fips`), OS kernel (`seccomp-bpf`, `setrlimit`, filesystem symlink/permission enforcement). | A pinned Verus and the Rust that belongs to it (the build itself uses the current stable Rust), `cargo deny` (`deny.toml`), `cargo audit`, `npm audit`, Trivy Distroless image scan, Syft CycloneDX SBOM, SLSA build provenance (`actions/attest-build-provenance`), and CI trust-gate build-vs-verifier AST equivalence check (`trust account: justified` across all four crates). |

---

## 4. Reproducing the Assurance Attestation Locally

```bash
# 1. Inspect the pinned backend configuration and install Verus
pdd-kit tool verus knowledge crates/gantry-markings/src/engine.rs
pdd-kit tool verus install

# 2. Verify every attested crate and its trust account (must end in "trust account: justified")
for crate in crates/gantry-markings crates/gantry-models crates/gantry-store crates/gantry-core; do
  node .github/pdd-kit/trust-gate.mjs verus --crate "$crate"
done

# 3. Confirm the committed CI gate matches PDD Kit
pdd-kit tool verus trust-gate --check

# 4. Run all of the suites below, and write a report
./scripts/run-assurance-suite.sh --strict --with-ui --report-json /tmp/gantry-assurance-report.json

# 5. Generate a self-contained, SHA-256 checksummed Accreditation Evidence Bundle
./scripts/generate-assurance-bundle.sh --out-dir ./assurance-evidence-bundle

# 6. Encrypt stored files with the FIPS module of AWS-LC (needs Go and CMake). Passwords, signatures, and hashes
#    use other libraries: see "Cryptography" in SECURITY_ASSURANCE.md
cargo build --release -p gantry-server --features fips

# 7. Run a fuzzer (nightly + cargo-fuzz)
cd fuzz && cargo +nightly fuzz run fuzz_pdf_cdr -- -max_total_time=300
```

---

## 5. Tests of Functions, Fuzzing, Other Programs & External Checks

What is not proved is tested, with a suite built around a **100-file 100% inert synthetic corpus** (`F001`..`F100`, generated dynamically in memory in [`crates/gantry-server/tests/support/assurance_corpus.rs`](../crates/gantry-server/tests/support/assurance_corpus.rs) — zero live exploits and zero raw EICAR strings stored on disk):

| Suite | Scope | Command |
| :--- | :--- | :--- |
| **100-File Direct CDR & Pass-2 Idempotency** | PDF (12), OOXML/ODF (14), HTML/SVG/XML (10), Images/Polyglots (12), Archives/Nesting (12), Email/CSV/RTF/ICS/VCF/EPUB/OLE2 (12), Inert Threats/Spoofs (10), Encrypted/DLP/Markings/MIP/Dirty Words (10), Clean Baselines (8); Pass-2 strict idempotency, custom policy RBAC, `422` fail-closed binary headers, provenance watermarking, and PDF 1.5+ controlled-decryption round-trip. | `cargo test -p gantry-server --test high_assurance_cdr_e2e` |
| **100-File Cross-Domain L2H & H2L Transfers** | Full 100-file Low-to-High (`OFFICIAL -> PROTECTED`) and High-to-Low (`SECRET -> OFFICIAL`) runs, auto-promotion of embedded `SECRET` banners/MIP labels, incomparable-caveat fail-closed handling, Separation of Duties (submitter & sponsor), 3-of-N dual-control quorum, reject/remediate, Diode one-way transport, Watched-Folder connectors, API-key `R`/`W` ACLs, multi-tenant clearance isolation, Ed25519 receipt verification, and SHA-256 audit chain integrity. | `cargo test -p gantry-server --test high_assurance_transfers_e2e` |
| **1,600-Case Adversarial Mutation Fuzzer** | Deterministic PRNG byte flips, truncations, magic-byte swaps, polyglot appends, and extreme depth/ratio mutations across all 10 parsers & CDR engines (panic-free, bounded memory, safe fallback/fail-closed invariants) + 28 `libFuzzer` targets in [`fuzz/`](../fuzz/). | `cargo test -p gantry-services --test cdr_fuzz_and_invariants` |
| **Live Isolated Binary Sandbox & Gateways** | Real `gantry` binary spawned with `--cdr-sandbox` (`--cdr-worker` + `--parser-worker`), `--sandbox-selftest`, `--encrypt-at-rest` (AES-256-GCM + `0600` key custody), `--ism-password-policy`, live RFC 3507 ICAP server, live RFC 5321 SMTP email gateway relay (sanitize-and-forward vs `550` quarantine), Structured Data Guard (XML/JSON/CSV), MCP JSON-RPC 2.0, and standalone CLI `--verify-audit-log`. | `cargo test -p gantry-server --test high_assurance_sandbox_gateways_e2e` |
| **mTLS/ICAPS TLS 1.3, Two-Node UDP/FEC Diode & Crash Durability** | Real mutual TLS HTTPS (valid cert `200`, missing & rogue-CA certs rejected), ICAPS over TLS 1.3, two-node UDP/FEC air-gap transfer with simulated packet loss + FEC recovery + replay `409` + 1-byte tamper rejection, 24-way concurrent bomb storm, and mid-transaction `SIGKILL` SQLite WAL + audit-chain durability. | `cargo test -p gantry-server --test high_assurance_mtls_diode_chaos_e2e` |
| **External Validator Oracle & Visual Fidelity** | The project checks its own CDR output with external tools including `qpdf --check`, `qpdf --qdf`, `pdftoppm` pixel-level visual fidelity (`>= 99.5%`), `exiftool` (zero leaked EXIF/XMP/GPS/Author/JS), `oletools`/`olevba` (zero VBA macros), `xmllint` well-formedness, and Pillow image round-trip. | `docker --context colima compose -p gantry-assurance -f docker-compose.assurance.yml --profile oracle run --rm --build cdr-oracle` |
| **Cleaned pages in a real browser** | Opens 150 deliberately awkward web pages, SVG pictures, and XML files in Chromium after cleaning, and fails if any of them runs script. The same samples uncleaned have to run it, so that the test proves something. | `cd frontend && npx playwright test e2e/cleaned_pages.spec.ts` |
| **Playwright Browser UI E2E** | `/clean` multi-format SVG/HTML disarm + clean byte download + XXE fail-closed; `/transfers` L2H auto-release, H2L quarantine hold, submitter SoD UI lock, and independent approver release & download. | `cd frontend && npx playwright test e2e/transfers_cdr.spec.ts` |

### Supporting Infrastructure Stack (`docker-compose.assurance.yml`)

Gantry's production container (`Dockerfile`) runs on **shell-less Google Distroless** (`gcr.io/distroless/base-nossl-debian13:nonroot`, `UID 65532`). Multi-container testing supports Mailpit (SMTP), RustFS (S3 MFT), ClamAV (`--profile av`), **Squid Proxy -> Gantry ICAP** real-world interop (`--profile interop`), and the **External Oracle** (`--profile oracle`):

```bash
# Core Distroless stack + Squid Proxy ICAP interop:
docker --context colima compose -p gantry-assurance -f docker-compose.assurance.yml --profile interop up -d --build

# Run the project's external validation suite against live Distroless Gantry:
docker --context colima compose -p gantry-assurance -f docker-compose.assurance.yml --profile oracle run --rm --build cdr-oracle

# Full stack with live ClamAV multi-AV (fail-closed):
GANTRY_CLAMD_ADDR=clamav:3310 GANTRY_CLAMAV_FAIL_CLOSED=true \
  docker --context colima compose -p gantry-assurance -f docker-compose.assurance.yml --profile av up -d --build
```

> **Note:** Upgrading PDD Kit or its pinned Verus release requires regenerating `.github/pdd-kit/trust-gate.mjs` via `pdd-kit tool verus trust-gate` and updating the pinned version in `.github/workflows/ci.yml`.
