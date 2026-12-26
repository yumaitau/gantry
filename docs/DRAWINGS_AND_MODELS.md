# Drawings and CAD models

- [Building models and STEP](#building-models-and-step): `.ifc`, `.stp`, `.step`, `.p21`
- [DXF drawings](#dxf-drawings): `.dxf`

DWG, Revit, MicroStation, and SolidWorks files cannot be cleaned, and are held. Ask the sender for DXF, IFC, or STEP, which most CAD programs can write. An `.ifczip` file is cleaned like any other ZIP archive.

Both formats are lists of objects as text. Gantry reads every object, checks each value, and writes the file again. Numbers stay as they are, digit for digit, and so do the numbers with which objects name each other. A file that cannot be read from start to end is refused, and the reason names the line.

## Building models and STEP

STEP (ISO 10303-21) is how CAD programs exchange parts, and IFC, the format of building models (BIM), is written in it.

| What | What Gantry does |
| --- | --- |
| Walls, parts, properties, and all other records | Stay, with the same values |
| Name and folder of the file, author, organisation, programs, and who authorised it (`FILE_NAME`) | Go. The time stays. |
| Remarks between the records, and everything behind the end | Go |
| Pictures in the model (`IfcBlobTexture`) | Cleaned like any other picture. One that cannot be cleaned is replaced by one that says so. |
| Addresses of pictures on the internet or on a server (`IfcImageTexture`) | Only the name of the picture stays, so that the program loads nothing |
| Other binary values | Emptied |
| Digital signatures | Go, because they do not fit the cleaned file |

A model that takes parts from other files (the `REFERENCE` section of edition 3) is refused, and so is one in which two records have the same number.

## DXF drawings

| What | What Gantry does |
| --- | --- |
| Lines, texts, blocks, layers, layouts, and all other objects of AutoCAD | Stay, with the same values |
| Macros (`VBA_PROJECT`) | Go |
| Files of other programs in the drawing (OLE), and objects of other programs (proxies) | Go. In a drawing of Civil 3D or Plant 3D that can be a lot. Have the sender explode them, or use **Export to AutoCAD** there. |
| Other drawings, pictures, and PDFs that the drawing shows | They are not in the file. The drawing keeps their names without the folder, so send them together, in one ZIP archive. |
| Data that is not text (`310`), such as small pictures of blocks | Goes |
| Solids (ACIS) | Stay. Gantry reads them value by value, but does not work out whether their shape makes sense. |
| Who saved it, its title, author, and other properties | Go |
| Remarks (`999`), small pictures of the drawing, and everything behind the end | Go |

Binary DXF files are refused. Save the drawing as an ordinary DXF file.

## In both

- **Folders and servers go from names.** `\\server\projects\base.dwg` becomes `base.dwg`. Opening such a file would send the Windows account of the reader to that server. Addresses that start a program, such as `file:` and `javascript:`, go too. Links to web pages stay.
- **Markings and sensitive data are found as people read them.** STEP breaks lines within words and can write letters as numbers, and AutoCAD puts codes for fonts between letters. The checks read the text without them.
- **People who are named in the model itself stay,** for example as the contact for a building. A DLP policy can find them.

## In the report

| Code | Meaning |
| --- | --- |
| `CAD-MALFORMED` | The file cannot be read from start to end. It is refused. |
| `CAD-HIDDEN` | Remarks and other data that programs do not show |
| `CAD-METADATA` | Who made the file, where, and with which program |
| `CAD-LINKS` | Folders, servers, and addresses that start a program |
| `CAD-EMBEDDED` | Files and data of other programs |
| `CAD-MACROS` | Macros |
| `REMOTE-CONTENT` | Pictures or drawings that would have been loaded from the internet or a server. The setting **Content from the internet** of the CDR policy says what happens to them. |
