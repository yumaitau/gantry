# Self-attestation

How Gantry is developed, against the practices that government buyers ask suppliers about. It is a statement by its makers, with evidence that you can look at. It is **not** a certificate, and it does not replace an outside test or an IRAP assessment. There has been neither.

| Against | Practices | Yes | Partly | No | Does not apply |
| :--- | :---: | :---: | :---: | :---: | :---: |
| [NIST SP 800-218](ssdf.md), Secure Software Development Framework 1.1 | 42 | 19 | 21 | 2 | 0 |
| [ISM, Guidelines for software development](ism.md), December 2026 | 116 | 52 | 42 | 18 | 4 |

These cover how the software is made. What the software does for you is in the [ISM matrix](../ISM_CONTROLS_MATRIX.md) (85 controls) and in [Security assurance](../SECURITY_ASSURANCE.md).

- **Yes** means that it is done, and the linked file shows it or says how.
- **Partly** and **No** say what is missing. We wrote them for ourselves too: it is the list of what to do next.
- We left out the controls for training AI models and for mobile apps, because Gantry has neither.
- Every link to evidence is checked by a [script](../../scripts/attestation.py), and the words of the ISM are compared with those of ASD.

## What is missing most

1. **A second person.** One maintainer writes, approves, and releases. AI reviewers look at changes to security and find real faults, but they are not a person who answers for it.
2. **Protection of the main branch,** and signed commits.
3. **An outside penetration test,** and a tool for static analysis beyond the linter.
4. **Promised times for fixes,** published advisories, and private reports on GitHub.
5. **Builds that anybody can repeat** byte for byte.

## Check it yourself

| What | How |
| :--- | :--- |
| Tests, lint, and proofs | `./scripts/run-assurance-suite.sh`, and the [runs on GitHub](https://github.com/yumaitau/gantry/actions) |
| All evidence in one folder, with hashes | `./scripts/generate-assurance-bundle.sh --out-dir ./evidence` |
| Origin of a release | [Check what you downloaded](../RELEASES.md#check-what-you-downloaded) |
| Gantry on your own server | [Acceptance test](../ACCEPTANCE_TEST.md) |
| This attestation | `python3 scripts/attestation.py --check` |

## Statement

For the producer to sign, once for each release. **Until it is signed, nobody has made this statement.**

> **Product:** Gantry, version ____________, commit ____________
>
> **Producer:** ____________
>
> On behalf of the producer, I state that
>
> 1. the software named above was developed as described in the pages of this folder at that commit,
> 2. each practice marked **Yes** was followed for this version, and the evidence named there exists,
> 3. the practices marked **Partly** or **No** are not, or not fully, followed, and the pages say what is missing,
> 4. the producer knows of no weakness in this version that attackers already use, except those listed here: ____________,
> 5. the producer will tell known customers if one of these statements stops being true.
>
> This is a self-attestation. No independent party has checked it.
>
> **Name and role:** ____________  **Date:** ____________  **Signature:** ____________

Whoever signs has to be allowed to bind the producer. Keep the signed copy with the release, and give it to customers on request.

The questions follow those of the American [form for secure software development](https://www.cisa.gov/secure-software-attestation-form), which agencies there may ask for. This page is not that form.

## Keep it up to date

Go through [`practices.json`](practices.json) before each release: change what is different, run `python3 scripts/attestation.py`, update the numbers above, and have it signed. The ISM changes every three months.
