#!/usr/bin/env bash
# Run from docs/film/source. Leave the previous cut intact until the export passes review.
set -euo pipefail
film=Gantry
poster=Cover
dest=out
mkdir -p "$dest"
browser=()
if [[ -n "${BROWSER_BIN:-}" ]]; then
  browser+=("--browser-executable=$BROWSER_BIN")
fi
remotion render index.tsx "$film" "$dest/picture.mp4" --codec=h264 --pixel-format=yuv420p \
  --crf=17 --image-format=png --muted --concurrency="${JOBS:-6}" "${browser[@]}"
remotion still index.tsx "$poster" "$dest/cover.png" "${browser[@]}"

# The existing film supplies the edited, credited music. Preserve its AAC packets.
ffmpeg -v error -y -i "$dest/picture.mp4" -i ../gantry.mp4 -map 0:v:0 -map 1:a:0 \
  -c copy -movflags +faststart -metadata title="Gantry | Open-source file security" \
  -metadata comment="Music: Trap Culture by Sebastián Lorca Díez (BASE RAP), edited. https://archive.org/details/BASERAP_20180210_0120 — CC BY 3.0 https://creativecommons.org/licenses/by/3.0/" \
  "$dest/gantry.mp4"
ffmpeg -v error -xerror -i "$dest/gantry.mp4" -f null -
