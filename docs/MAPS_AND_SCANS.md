# Maps and scans

- [TIFF files](#tiff-files): scans, faxes, aerial photos, and heights
- [Shapefiles](#shapefiles)
- [GeoPackage](#geopackage)
- [KML and KMZ](#kml-and-kmz)

GML, GPX, and GeoJSON files are cleaned like other XML and JSON. File geodatabases, NITF, MrSID, and MBTiles cannot be cleaned, and are held.

## TIFF files

TIFF files hold scans and faxes with many pages, and also maps, aerial photos, and heights (GeoTIFF). Gantry opens every page in its sandbox and writes a new file. Nothing of the old file is copied without being understood.

### What stays

- Every page, in its order, and masks that say which dots of a page count
- Every number: 1 to 64 bits, with or without a sign or decimals, and with any number of bands, such as infrared
- Colour tables, resolution, and which way up a page is
- The position of a map: size of a dot, tie points, matrix, and the numbers of the reference system, such as EPSG:7855
- The number that stands for "no data", and the scale and offset of each band
- The rational polynomial of satellite pictures

Black and white pages are written as fax data (Group 4), and everything else is packed without loss (Deflate). Pages that were stored as JPEG are written as JPEG again, so their colours can change a little.

### What goes

- All text: descriptions, names, programs, dates, the names of reference systems, and notes of GDAL
- EXIF, GPS, XMP, IPTC, and colour profiles
- Smaller copies of a page (thumbnails, overviews), because nobody compares them with the page. `gdaladdo` makes new ones.
- Tags that Gantry does not know, and data that no page uses

The report counts what was left out.

### What is checked

- Markings, sensitive data, and other text on every page, if [reading text in pictures](reference/CONFIGURATION.md#--ocr-models--gantry_ocr_models) is on. For pages with more than 8 bits, the lowest number is taken as black and the highest as white, so that text cannot hide in a small range.
- QR codes on every page. A CDR policy can paint over them on pages with 1 or 8 bits. Other pages would lose measurements, so the file is blocked instead.

### What is refused

- BigTIFF (files over 4 GB, and those written with `BIGTIFF=YES`)
- Pages packed as ZSTD, LERC, WebP, or old-style JPEG, and pages with 10, 12, or 14 bits. Change them first: `gdal_translate -co COMPRESS=DEFLATE in.tif out.tif`
- Damaged pages. The reason names the page.
- More than 5,000 pages, or pages that take more memory than the policy allows

## Shapefiles

A map in this format is several files with the same name. Send them together in a ZIP archive, or one by one.

| File | What Gantry does |
| --- | --- |
| `.shp` | Reads every shape, checks its counts, and writes it again with the same numbers. All kinds of shapes are supported. |
| `.shx` | Works out again where each shape starts, so that it fits the cleaned `.shp`. |
| `.dbf` | Writes every row again. Columns for numbers, dates, and yes or no may hold nothing else. The day of the last change goes. |
| `.prj`, `.qpj`, `.cpg` | Cleans them as text. |
| `.shp.xml` | Cleans it as XML. |
| `.sbn`, `.sbx`, and others | Leaves them out. Programs make them again. |

What is taken out:

- **Deleted rows.** A program that deletes a row only marks it, and its contents stay in the file (`MAP-DELETED`). Gantry empties it. The row itself stays, because shapes and rows belong together by their number.
- **Data that belongs to no shape and no row,** also in the unused parts of the headers (`MAP-HIDDEN`).

A file with counts that do not fit is blocked (`MAP-MALFORMED`). So are tables with columns for long notes, which are in one more file (`.dbt`), and tables of other programs than maps.

## GeoPackage

A GeoPackage (`.gpkg`) is a whole map in one file, and the usual format of QGIS. It is a SQLite database. Gantry reads it with a reader of its own that is written in memory-safe Rust, and makes a new database.

| What | What Gantry does |
| --- | --- |
| Layers with shapes, and tables without | Stay, with every row, its number, and its values. Every shape is read from start to end. |
| Aerial photos and other maps made of pictures | Stay. Every picture is cleaned like any other. JPEG pictures are saved again, so their colours can change a little. |
| Photos in the rows of a table | Cleaned like any other picture. The checks read the text in them, if [reading text in pictures](reference/CONFIGURATION.md#--ocr-models--gantry_ocr_models) is on. |
| The index that finds shapes on the map | Made again |
| Reference systems, titles, descriptions, and lists of allowed values | Stay |
| Rules (triggers), queries (views), styles, and QGIS projects in the file | Go (`MAP-ACTIVE`). Styles and projects can have Python in them, which QGIS runs. |
| Notes about who made the map (`gpkg_metadata`), and when a layer was changed | Go (`MAP-METADATA`) |
| Deleted rows, and pages that were given up | Go (`MAP-DELETED`) |
| Files in the rows that are not pictures | Go (`MAP-EMBEDDED`) |

A map with a damaged page, a shape that cannot be read, or a table without row numbers is refused.

**Other SQLite databases** cannot be cleaned, and are held. The checks for markings and sensitive data read each of their cells. Deleted rows are searched as they stand in the file, where one cell touches the next, so a word in them can be missed.

## KML and KMZ

A KML map can load other maps, pictures, and styles from the internet as soon as somebody opens it, and again every few seconds. Whoever sent it then sees who opens it, and for some maps also which part of the world they look at. Gantry takes out everything that comes from the internet (`REMOTE-CONTENT`):

- Links to other maps (`NetworkLink`), pictures laid over the map, icons, sounds, and styles. A place whose icon goes gets the usual pin.
- Pictures and other content in the texts of places

These stay: files within the same KMZ archive, links that a person has to follow, and the usual pins of Google Earth, which come from Google (`maps.google.com/mapfiles/`).

The texts of places are web pages, and are cleaned like those: scripts go. To keep content from the internet, set **Content from the internet** to **Allow** in the CDR policy.
