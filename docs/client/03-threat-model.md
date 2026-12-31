# Document control

| Item | Value |
|---|---|
| Document | Gantry threat model |
| Client | {{CLIENT_NAME}} |
| Installation | {{ENVIRONMENT_NAME}} |
| Classification | {{CLASSIFICATION}} |
| Highest marking of files | {{HIGHEST_MARKING}} |
| Document owner | {{DOCUMENT_OWNER}} |
| Version | {{VERSION}} |
| Date | {{DATE}} |

# Introduction

## Purpose

This document lists who could attack Gantry or misuse it, how, what stands against that, and what remains. {{CLIENT_NAME}} decides whether it accepts what remains.

## Method

The drawing below shows where data passes from something less trusted to something more trusted. For each of these places, we asked what could be faked, changed, denied, disclosed, blocked, or used to gain rights (STRIDE). The makers' own list of findings, with those that were fixed, is public in the repository.

Ratings are a proposal. **Likelihood** and **impact** are after the measures in the table: low, medium, or high.

## Who might attack

| Who | What they want | What they can do |
|---|---|---|
| Criminals, by mail and the web | A way in, or ransom | Send any file, often, to many |
| A state | A way into the higher network, unnoticed | New weaknesses, much time, knows this code |
| Somebody inside | Take data out, or get around a rule | An account, a clearance, knowledge |
| A partner whose computer was taken over | A way in | Sends files that look right |
| An administrator | Anything | Access to the host |

## What is worth protecting

| What | Why |
|---|---|
| The network behind Gantry | It trusts what Gantry releases |
| Files and what Gantry says about them | Classified or personal |
| The rules and approvals | Whoever changes them decides what passes |
| Keys | They open stored files, and vouch for receipts |
| The audit log | It shows what happened |
| That it works | Mail and work stop without it |

# Trust boundaries

![Figure 1. Trust boundaries TB1 to TB7.](images/03-trust-boundaries.png)

# Threats

## TB1: files and senders to the protocols

| ID | Threat | Measures | Likelihood | Impact |
|---|---|---|---|---|
| T1 | A file with new malware passes the scan | The file is written again, so what makes it dangerous is left out. Files that cannot be cleaned are held | Low | High |
| T2 | A file says it is something else, or is two things at once | The content decides. Programs and web pages under another name, and files that can be read in two ways, are held. The profile can hold every name that does not fit | Low | High |
| T3 | A file is built to use up memory, time, or disk | Limits for each file and step, and for connections of one sender | Medium | Medium |
| T4 | A file goes around Gantry, such as over another mail server | Firewall and mail connector of {{CLIENT_NAME}} | Medium | High |
| T5 | Many files at once make others wait | Turns, limits, files that nobody waits for leave room | Medium | Medium |
| T6 | A faked sender | Not checked by Gantry. The mail filter in front does that | Medium | Medium |

## TB2: people with an account

| ID | Threat | Measures | Likelihood | Impact |
|---|---|---|---|---|
| T7 | Somebody approves their own file | The server compares the reviewer with the sender and sponsor. The proof covers the identity comparison. Tests cover its use during approval. | Low | High |
| T8 | Two people work together, or one has two accounts | Several approvers, the monthly check, reviews of accounts | Low | High |
| T9 | A stolen password or session | Session expiry, identity provider sign-in and optional second-factor checks for sensitive actions (`GANTRY_REQUIRE_MFA`) | Low | High |
| T10 | Somebody sees what is marked higher | Clearance is checked for every list, search, and file | Low | High |
| T11 | Marked text is disguised to take it out | Letters that look alike, hidden text, text in pictures, and formatting are seen through. Not every trick is | Medium | High |
| T12 | A message hidden in the noise of a picture or in the wording | Not found by Gantry. Cleaning changes most pictures | Medium | Medium |

## TB3 and TB4: processes that read files

| ID | Threat | Measures | Likelihood | Impact |
|---|---|---|---|---|
| T13 | A file takes over the process that reads it | The full Linux sandbox restricts the worker to its input and output. Check the sandbox status before accepting files. | Low | Low |
| T14 | Such a process hides what is in the file, or gives back a bad copy | The server validates the response format. Scanners, policy checks and reviewers provide additional checks. | Low | High |
| T15 | A weakness in the kernel lets it out of the sandbox | Updates of the host. Containers and a machine of its own limit the damage | Low | High |
| T16 | A file takes over the server where it still reads itself | Written in Rust, with limits. Zstandard archives are read by a C library there, but only in a hunt | Low | High |

## TB5: released files

| ID | Threat | Measures | Likelihood | Impact |
|---|---|---|---|---|
| T17 | A released file turns out to be malicious later | Look back says who got it, and whether it was the cleaned copy | Medium | Medium |
| T18 | A file is changed after release | Signed receipts with hashes. Whoever receives it has to check them | Low | Medium |
| T19 | On the way over the diode, a bundle is lost, repeated, or changed | Signatures and numbers. The higher side notices gaps | Low | Medium |

## TB6: connected services

| ID | Threat | Measures | Likelihood | Impact |
|---|---|---|---|---|
| T20 | The antivirus is down or was changed | Files are held if it does not answer. A second engine finds what a changed one hides | Medium | Medium |
| T21 | The identity provider is taken over | It can give any role from groups. Limit which groups count, and look at new administrators | Low | High |
| T22 | A server that Gantry fetches files from is not the right one | Known keys for SFTP, encryption for SMB, names that cannot lead elsewhere | Low | Medium |
| T23 | Gantry is used to reach other servers | Administrators configure services and allow callback hosts explicitly. Limit outbound access at the firewall too. | Low | Medium |

## TB7: host, administrators, and build

| ID | Threat | Measures | Likelihood | Impact |
|---|---|---|---|---|
| T24 | An administrator of the host reads or changes data | Encryption helps against a stolen disk, not against them. Few people, their own monitoring, the log elsewhere | Low | High |
| T25 | An administrator of Gantry weakens the rules | A second administrator, the audit log, alarms | Low | High |
| T26 | The end of the audit log is deleted | A copy in the SIEM | Low | High |
| T27 | The source, a library, or the build is taken over | Locked versions, checks for known weaknesses, signed releases with a record of the build. Libraries are not all read by us | Low | High |
| T28 | Data or keys are lost | Checked backups, keys kept elsewhere, practice | Low | High |

# What remains

| ID | Risk | Proposal | Accepted by |
|---|---|---|---|
| R1 | Nobody outside has tested Gantry | A penetration test and an assessment before it protects something that matters | |
| R2 | A mistake in Gantry opens the only barrier | A second, different barrier for the most sensitive networks, such as a diode or another maker's filter | |
| R3 | One server, so an outage stops the exchange | A restore that was practised, and a decision who may use which other way meanwhile | |
| R4 | Hidden messages and clever disguises get out | People who look at the content, and rules for who may send files down | |
| R5 | People approve without looking | Policies that ask for a look first, the monthly check, training | |
| R6 | Files that cannot be cleaned are released by override | Turn off the urgent override in the policy, or watch each use | |

# Review

Look at this document again when {{CLIENT_NAME}} connects something new, takes files with a higher marking, installs a new version with changes to security, or after an incident, and at least once a year.
