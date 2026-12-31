# Rebuild the Gantry film

Run these commands in this directory with Node.js, npm and FFmpeg installed.

```sh
npm ci
npm run check
npm run render
```

The render writes `gantry.mp4` and `cover.png` into the local `out/` directory. Review both before replacing the two files in the parent directory. The script copies the edited AAC track from the existing `../gantry.mp4` without re-encoding it. Keep that file in place until the export finishes. If the soundtrack is missing, restore the film from the repository. The [music credit and licence](../README.md#credit) travel with every copy.

- [index.tsx](index.tsx) sets the cuts, captions, viewport crops and pointer positions. The timeline runs for 112 beats at 132 beats per minute, rendered at 1920 × 1080 and 60 frames per second. Crop coordinates refer to the 1280 × 720 browser viewport. The source images have twice that resolution.
- [Port.tsx](Port.tsx) draws the harbour, ship, crane and documents. The drawings are illustrations. The console close-ups come from [the original demonstration captures](public).
- [render.sh](render.sh) renders both compositions, attaches the sound and decodes the result to check for errors. Remotion selects its browser by default. Set `BROWSER_BIN` to the path of a local Chrome Headless Shell to use that instead. If memory runs low, try `JOBS=2 npm run render`. The default is six parallel frames.

The film uses DM Sans and IBM Plex Mono from the pinned Fontsource packages. Rendering is independent of the Gantry server and its build.
