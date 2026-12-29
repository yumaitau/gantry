# Client pack

Documents to give to a client, or to paste into the client's own template.

| Document | For | Markdown | Word |
| :--- | :--- | :--- | :--- |
| High-level design | Architects, platform teams | [01-high-level-design.md](01-high-level-design.md) | [docx](01-high-level-design.docx) |
| Security design | Security advisers, assessors | [02-security-design.md](02-security-design.md) | [docx](02-security-design.docx) |
| Threat model | Security advisers, assessors | [03-threat-model.md](03-threat-model.md) | [docx](03-threat-model.docx) |

These belong with them:

- [Deployment guide](../admin/deployment-guide.md) and [operating procedures](../admin/operating-procedures.md)
- [Walkthroughs](../guides/00-about-the-walkthroughs.md) for everybody who uses Gantry
- [Security assurance](../SECURITY_ASSURANCE.md): each claim with its evidence, and the [acceptance test](../ACCEPTANCE_TEST.md)
- [Self-attestation](../attestation/README.md): how Gantry is made, against the practices of NIST, and what is missing
- [ISM controls](../ISM_CONTROLS_MATRIX.md)

## Use it for a client

1. Take the Word files. They use only Word's own styles, so they take on the look of the template that you paste them into (**Use Destination Styles**).
2. Replace the placeholders, once each:

   | Placeholder | With |
   | :--- | :--- |
   | `{{CLIENT_NAME}}` | The name of the organisation |
   | `{{ENVIRONMENT_NAME}}` | The name of the installation |
   | `{{LOCATION}}` | Where it runs: data centre, or cloud region |
   | `{{CLASSIFICATION}}` | The marking of the document |
   | `{{HIGHEST_MARKING}}` | The highest marking of files that it may take |
   | `{{DOCUMENT_OWNER}}` | A person or role |
   | `{{VERSION}}`, `{{DATE}}` | Of the document |

   Then search for `{{` to see that none is left. The diagrams have none.
3. **Take out what the client does not use,** such as mail, drives, or the diode, and the ways to install that they did not choose.
4. Agree with the client who accepts each remaining risk in the threat model.
5. Do not add claims. Nobody has certified or accredited Gantry, and these documents say so.

## Make the files again

```bash
bash docs/client/build.sh
```

It draws the diagrams, writes the Word files, and checks that links, images, and placeholders are right. You need Python 3, `pandoc`, and `rsvg-convert`.
