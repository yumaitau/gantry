# Checking the effectiveness of file cleaning

These are the project's own tests. Using separate programs to read the output does not make the work an independent laboratory assessment. A file refused by policy is a different outcome from a usable rebuilt file.

## What the public figures describe

The [public results](https://gantry.yumait.au/#evidence) identify a historical report called `after_all_fixes_unbiased.md`. Its displayed table names 17 of the 23 cases, counting grouped rows separately. The [benchmark source at 2bc1e71](https://github.com/yumaitau/gantry/blob/2bc1e710ed8422664338610f24c236eebd5bbcc4/scripts/benchmark-suite.py) identifies how to build and score the cases. This is a reference revision of the harness. The original result file, tool versions and exact server revision are unconfirmed. Do not attribute those figures to the current release or use them as acceptance thresholds.

`build_corpus` defines 23 cases. They cover PDF, Office, RTF, images, web content, XML and archives, including benign documents. One case checks antivirus alone. The cleaning summary excludes it. The remaining 22 include controls for which the baseline check found no active content. Only cases with a positive baseline count towards the 15 in the first row.

| Historical observation | How to check a new run |
| --- | --- |
| 12 returned outputs without detected active content, three blocks, zero surviving cases out of 15 | In `summarize`, compare the baseline with each output audit. Count unsupported inputs, errors and absent outputs separately from deliberate blocks. |
| Zero reported residual hygiene cases and zero metadata leaks | Inspect `residual_hygiene` and `metadata_leaks` for returned files. This covers the markers the tools look for. It does not show that all sensitive information was removed. |
| Mean document layout similarity 99.90%, searchable text recall 99.80%, image peak signal-to-noise ratio 82.18 dB | Collect the measured sample count for each mean. Review document ink masks, extracted text and image comparisons separately. A missing measurement contributes no score. Check meaningful changes to figures, formulas and links by hand. |
| All reported second passes byte-identical | Count the returned outputs with `pass2.byte_identical` true over all first-pass outputs. Report missing second passes. A second verdict of clean alone does not prove identical bytes. |
| Median 8.1 ms | Check the local cleaning request timings in `run_gantry_cdr` and the median in `summarize`. This excludes real network transit and the rest of a transfer. Measure full transfers separately on the proposed hardware. |

The public page reports checks with qpdf and Poppler for PDFs, oletools for Office and RTF objects, ExifTool for metadata, LibreOffice for opening and rendering, and format-specific readers for structure. Retain the versions and each grader's output. A grader that misses the test marker in the input cannot demonstrate its removal.

## Run a local acceptance check

Use the [gauntlet](../scripts/cdr-gauntlet.py) for a new scorecard on a buyer's files. It uses its own fixtures and checks. Its total cannot reproduce the 23-case benchmark. Keep the benchmark harness separate. It has external service integrations.

1. Use an isolated Linux test installation and an authorised test account. Record the Git commit or release digest, the settings of the `default` policy, platform and enabled services. The gauntlet uses only `default` for the supplied corpus. It has no option to select a named pilot policy. Use the site's normal secret manager to supply `GANTRY_API_KEY` to the process. Keep credentials out of the command line and logs.
2. Provide Python 3, Pillow, openpyxl, LibreOffice (`soffice`), Poppler (`pdfinfo` and `pdftoppm`) and `unzip`. Record versions. Work in a disposable environment without sensitive material. Check the available tools and any skipped measurements before interpreting the result.
3. From the repository root, put approved, non-sensitive samples in a fresh `pilot-files` directory. Include a known-good document of each required type. Keep a private list of expected outcomes and input hashes. Use a fresh output path outside that directory.

```sh
git rev-parse HEAD
python3 scripts/cdr-gauntlet.py --url http://127.0.0.1:8080 \
  --corpus-dir ./pilot-files --json-out ./pilot-scorecard.json
```

4. Check the exit status, individual rows and console output. The script also runs built-in cases and a parser-worker check. It skips empty files and files over 50 MiB in the supplied folder and ignores hidden filenames. Reconcile the inventory to the `Corpus` rows. A refusal can pass the safety check. Record it as a refusal and separately decide whether a reader needed that file. A passing row may also say `NOT COMPARED`. For supplied Office and PDF files the script checks page counts and visually compares only the first page. ZIP checks cover unpacking. There is no minimum similarity score. The second pass checks for a clean verdict. The scorecard retains neither output. The first-pass files are temporary and the script discards the second-pass bytes.
5. For a named policy, manual review or a byte comparison, run a separate check on the same approved samples.

   - Use an authenticated `POST /api/v4/cdr/protect/?policy={policy}&name={filename}&format=json` with the URL-encoded policy and filename and the file bytes as `application/octet-stream`. Record the policy and outcome.
   - For a successful clean or sanitised result, decode `api_response.sanitized_base64` into a restricted test directory outside the corpus. Repeat with those bytes and the returned `api_response.report.sanitized_filename` (or the original name if absent). Keep both outputs separately.
   - Review all relevant pages and contents against the original. Compare SHA-256 hashes of the two outputs if byte identity matters. Record a refusal or missing output separately and delete the copies according to the test retention policy.

6. Save the scorecard, skipped cases, checksums and settings together. Compare the results after an update and after restoring the previous build. If a required check was interrupted or unavailable, record it as incomplete and rerun it before acceptance. Keep customer filenames and results private.

## Brief for an independent laboratory

Agree on formats, limits, policy and expected behaviour before handing over a pinned build. Include editable documents, signed and encrypted examples, ordinary images and archives, and controls with known metadata, links, macros or embedded objects. Include supported and unsupported formats. The laboratory should choose additional samples independently.

Require separate counts for usable outputs, refusals, unsupported cases, errors and missing checks. Fail a case if prohibited active content or a specified metadata marker remains, a mandatory inspection fails open, or a refused file is delivered. For returned files require independent opening, expected text and business values, agreed rendering tolerances and a repeat pass. Record all deviations and the effect on legitimate content. Ask for the environment, case identifiers, hashes, tools, repeatable method and signed findings. Agree on secure evidence handling and retesting before the work starts.

## Continuous checks

Parser fuzzing remains manual. The current release checks do not establish continuous coverage. A scheduled run needs a bounded execution budget and a private place for diagnostic files with an owner and a retention period. Do not publish raw crash inputs or customer material in the public repository. Until that is in place, record scheduled coverage as outstanding.

To run a fuzz target by hand, use a checkout of its own, a nightly Rust toolchain and `cargo-fuzz`:

```sh
(cd frontend && npm ci && npm run build)
python3 fuzz/make_seeds.py
mkdir -p fuzz/corpus/media ~/gantry-fuzz-private/media
cargo +nightly fuzz run media fuzz/corpus/media fuzz/seeds/media -- \
  -max_total_time=300 -rss_limit_mb=2048 -timeout=15 -print_funcs=0 \
  -artifact_prefix="$HOME/gantry-fuzz-private/media/"
```

- `cargo +nightly fuzz list` names all targets. `make_seeds.py` writes small valid files for each of them, made by the script or taken from the tests of this repository. It fails if a target has none, because a target that turns most input away at once would report no crash without having read anything.
- Keep `-print_funcs=0`. Otherwise the fuzzer looks up the name of each function that it reaches for the first time. On macOS that took nearly all of the time in our test, so most targets made fewer than a hundred runs in 50 seconds.
- **Compare the number of runs with the number of starting files.** A run that made only a few more has read those files once and tried almost nothing new.
- Record the commit, the toolchain, the time for each target, the number of runs and the coverage (`cov`) at the end. A target that did not build, made no runs or was interrupted is not checked. It has not passed.
- No crash within a set time is no proof that there is none. It says only how far this run got.
- Keep what the fuzzer writes outside of the checkout, as above. Report a crash as described in [SECURITY.md](../SECURITY.md), and not in a public issue.
