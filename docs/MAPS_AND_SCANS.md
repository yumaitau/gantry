# Maps and scans (TIFF)

TIFF files hold scans and faxes with many pages, and also maps, aerial photos, and heights (GeoTIFF). Gantry opens every page in its sandbox and writes a new file. Nothing of the old file is copied without being understood.

## What stays

- Every page, in its order, and masks that say which dots of a page count
- Every number: 1 to 64 bits, with or without a sign or decimals, and with any number of bands, such as infrared
- Colour tables, resolution, and which way up a page is
- The position of a map: size of a dot, tie points, matrix, and the numbers of the reference system, such as EPSG:7855
- The number that stands for "no data", and the scale and offset of each band
- The rational polynomial of satellite pictures

Black and white pages are written as fax data (Group 4), and everything else is packed without loss (Deflate). Pages that were stored as JPEG are written as JPEG again, so their colours can change a little.

## What goes

- All text: descriptions, names, programs, dates, the names of reference systems, and notes of GDAL
- EXIF, GPS, XMP, IPTC, and colour profiles
- Smaller copies of a page (thumbnails, overviews), because nobody compares them with the page. `gdaladdo` makes new ones.
- Tags that Gantry does not know, and data that no page uses

The report counts what was left out.

## What is checked

- Markings, sensitive data, and other text on every page, if [reading text in pictures](reference/CONFIGURATION.md#--ocr-models--gantry_ocr_models) is on. For pages with more than 8 bits, the lowest number is taken as black and the highest as white, so that text cannot hide in a small range.
- QR codes on every page. A CDR policy can paint over them on pages with 1 or 8 bits. Other pages would lose measurements, so the file is blocked instead.

## What is refused

- BigTIFF (files over 4 GB, and those written with `BIGTIFF=YES`)
- Pages packed as ZSTD, LERC, WebP, or old-style JPEG, and pages with 10, 12, or 14 bits. Change them first: `gdal_translate -co COMPRESS=DEFLATE in.tif out.tif`
- Damaged pages. The reason names the page.
- More than 5,000 pages, or pages that take more memory than the policy allows
