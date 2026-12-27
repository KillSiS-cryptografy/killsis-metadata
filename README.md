# killsis-metadata

Terminal metadata analyst. Stdlib-only Python, no installs, no network.

It reads what files leak: EXIF GPS, device serials, authors, software, timestamps, comments, embedded files, archive entries, executable sections. Every file gets a privacy score 0-100 with the exact reasons and points. It can also strip metadata into a cleaned copy and prove the score dropped.

## Run

```
python3 metadata.py
python3 metadata.py demo demo
python3 metadata.py analyze photo.jpg
python3 metadata.py analyze photo.jpg --json
python3 metadata.py clean photo.jpg
python3 metadata.py clean photo.jpg -o safe.jpg
python3 metadata.py batch ./folder --report report.md
python3 metadata.py compare before.jpg after.jpg
python3 metadata.py report ./folder -o report.html --format html
python3 metadata.py watch ./folder
python3 metadata.py doctor
```

No command opens the interactive menu. `demo` creates sample.jpg, sample.png, sample.pdf and sample.docx with planted metadata so you can test instantly.

## What it parses

- Any file: type by magic bytes (extension is not trusted), size, md5/sha1/sha256, entropy, timestamps, strings, emails/urls/ips/usernames/paths found inside, embedded file signatures with offsets.
- JPEG: dimensions, segments, full EXIF (make, model, software, dates, artist, serials, lens), GPS decimal coordinates plus a maps link, thumbnail presence, XMP, ICC, comments.
- PNG: dimensions, text chunks, modification time, ICC, EXIF chunk. GIF: size, frames, comments, application. WebP: size, EXIF/XMP/ICC presence and EXIF parse.
- PDF: title, author, creator, producer, dates, page count estimate, JavaScript flag, attachments flag, encryption flag, urls and emails inside.
- DOCX/XLSX/PPTX/ODT: core properties (author, lastModifiedBy, dates, revision), app properties, custom properties, embedded media list, comments and track-changes presence.
- MP3: ID3v2 text frames and ID3v1. FLAC: Vorbis comments, vendor, picture presence. WAV: format, channels, sample rate, INFO chunks.
- MP4/MOV: atom tree, creation and modification times, encoder and tags, GPS atom when present. MKV: basic EBML checks only.
- ZIP/TAR: entries, dates, comments, suspicious paths, nested archives.
- PE/ELF: architecture, sections with per-section entropy, compile timestamp for PE, import count hint.

## Privacy score

Weights live in config: GPS 40, serial 20, author 15, device 10, software 5, timestamps 5, comments 5, embedded signatures 5. Score is capped at 100. Levels: high from 60, medium from 30. Change the weights in config.json if you disagree.

## Clean

`clean` never overwrites the original. Supported: JPEG drops APP1/EXIF, APP13 and comments; PNG drops text, time and EXIF chunks; PDF blanks the metadata dictionary values; DOCX/XLSX/PPTX/ODT scrubs core and app property values and removes custom properties; ZIP rebuilds without comments and with reset entry dates. After cleaning it re-analyzes both files and prints the before and after privacy scores.

## Config

Copy config.example.json to config.json and edit: string length and caps, entropy thresholds, batch extensions, skipped folders, watch interval, risk weights and levels, suspicious path parts, embedded signature table.

## Limits

- MKV parsing is basic: container presence checks, no full tag decode.
- PDF cleaning is best effort: it blanks the classic metadata dictionary. XMP packets, object streams and incremental-update history can still carry data. For a PDF that must be clean, rebuild it.
- Some formats are partial by design: RAR and 7z are detected but not listed, video metadata depends on what the encoder wrote, EXIF vendor maker notes are not decoded.
- Strings and entity extraction are heuristic. A clean score means nothing was found by these parsers, not a mathematical guarantee.
- Cleaning removes metadata containers, not pixels. A face, a sign or a reflection in the image stays in the image.

## Tests

```
python3 tests/test_metadata.py
```

38 checks, no network: magic detection, synthetic EXIF and GPS, PNG text, PDF and DOCX properties, ID3, MP4 atoms, ZIP entries, entropy, entities, embedded signatures, clean and verify for JPEG/PNG/PDF/DOCX, compare, batch, reports.
