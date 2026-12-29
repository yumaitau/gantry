#!/usr/bin/env bash
# Draw the diagrams, check the documents, and write the Word files.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")"
for tool in python3 pandoc rsvg-convert; do
  command -v "$tool" >/dev/null || { echo "$tool is missing" >&2; exit 1; }
done
python3 tools/diagrams.py
known='CLIENT_NAME|ENVIRONMENT_NAME|LOCATION|CLASSIFICATION|HIGHEST_MARKING|DOCUMENT_OWNER|VERSION|DATE'
for document in 0*.md; do
  if grep -oE '\{\{[^}]*\}\}' "$document" | grep -vE "^\{\{($known)\}\}$"; then
    echo "$document has a placeholder that the readme does not explain" >&2; exit 1
  fi
  while read -r image; do
    [ -f "$image" ] || { echo "$document: $image is missing" >&2; exit 1; }
  done < <(sed -nE 's/^!\[.*\]\((.*)\)$/\1/p' "$document")
  # The same content gives the same file.
  SOURCE_DATE_EPOCH=0 pandoc "$document" --from gfm+implicit_figures --to docx --resource-path . --output "${document%.md}.docx"
  echo "${document%.md}.docx"
done
