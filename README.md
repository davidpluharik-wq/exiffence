# exiffence

[![CI](https://github.com/davidpluharik-wq/exiffence/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/davidpluharik-wq/exiffence/actions/workflows/ci.yml)

Inspect and strip EXIF, GPS, XMP, IPTC, comments and PNG metadata offline, without
re-encoding the image.

Photos and screenshots carry more than pixels: camera and lens serial numbers, GPS
coordinates, author names, timestamps, software fingerprints, embedded XMP packets and
PNG text chunks. `exiffence` reads those bytes directly, tells you what a file would
reveal before you post it, and can write a cleaned copy that keeps the compressed image
data untouched.

```console
$ exiffence inspect examples/photo.jpg
examples/photo.jpg: JPEG 1x1, 1697 bytes
  fields (24):
    Make                      Acme Camera Co.                                   EXIF
    Model                     Acme X100                                         EXIF
    Orientation               1                                                 EXIF
    Software                  PhotoSuite 9.2                                    EXIF
    DateTime                  2026:07:14 20:31:05                               EXIF
    Artist                    Jane Example                                      EXIF
    Copyright                 Copyright 2026 Jane Example                       EXIF
    DateTimeOriginal          2026:07:14 20:31:05                               EXIF
    UserComment               Taken from the north bank                         EXIF
    BodySerialNumber          AC100-004217                                      EXIF
    LensModel                 Acme 35mm f/1.8                                   EXIF
    LensSerialNumber          L35-99812                                         EXIF
    GPSLatitude               50.087472 N                                       EXIF
    GPSLongitude              14.421250 E                                       EXIF
    GPSAltitude               255 m                                             EXIF
    GPSDateStamp              2026:07:14                                        EXIF
    GPSTimeStamp              18:31:05 UTC                                      EXIF
    Creator                   Jane Example                                      XMP
    Rights                    Copyright 2026 Jane Example                       XMP
    CreatorTool               PhotoSuite 9.2                                    XMP
    CreateDate                2026-07-14T20:31:05+02:00                         XMP
    By-line                   Jane Example                                      IPTC
    City                      Prague                                            IPTC
    Comment                   Resized for the family album                      JPEG COM
  findings (20):
    medium   author-or-owner    Acme Camera Co.                                   EXIF: Make
    medium   author-or-owner    Acme X100                                         EXIF: Model
    medium   timestamps         2026:07:14 20:31:05                               EXIF: DateTime
    medium   author-or-owner    Jane Example                                      EXIF: Artist
    medium   author-or-owner    Copyright 2026 Jane Example                       EXIF: Copyright
    medium   timestamps         2026:07:14 20:31:05                               EXIF: DateTimeOriginal
    medium   comments           Taken from the north bank                         EXIF: UserComment
    high     serial-number      AC100-004217                                      EXIF: BodySerialNumber
    medium   author-or-owner    Acme 35mm f/1.8                                   EXIF: LensModel
    high     serial-number      L35-99812                                         EXIF: LensSerialNumber
    high     gps-location       50.087472, 14.421250, 255 m                       EXIF: GPSLatitude/GPSLongitude
    medium   timestamps         2026:07:14 18:31:05 UTC                           EXIF: GPSDateStamp
    medium   xmp-metadata       XMP packet, 621 bytes                             XMP: packet
    medium   author-or-owner    Jane Example                                      XMP: Creator
    medium   author-or-owner    Copyright 2026 Jane Example                       XMP: Rights
    medium   timestamps         2026-07-14T20:31:05+02:00                         XMP: CreateDate
    medium   iptc-metadata      Photoshop IRB, 54 bytes                           IPTC: block
    medium   author-or-owner    Jane Example                                      IPTC: By-line
    medium   location           Prague                                            IPTC: City
    medium   comments           Resized for the family album                      JPEG COM: Comment
  notes (5):
    info     jfif               JFIF 1.01, 1x1 density                            APP0 JFIF: header
    info     software           PhotoSuite 9.2                                    EXIF: Software
    info     software           PhotoSuite 9.2                                    XMP: CreatorTool
    info     icc-profile        44 bytes, chunk 1/1                               APP2 ICC_PROFILE: profile
    info     other-app-segment  12 bytes                                          APP3: segment
  result: 20 sensitive findings; strip before sharing
```

Sensitive findings exit with status 1 so the command can be used as a check. Pass
`--fail-on never` when a report should always exit 0. Informational notes explain what
the stripper would remove or keep, and never affect the exit code.

## Stripping metadata

```console
$ exiffence strip examples/photo.jpg examples/diagram.png --out /tmp/exiffence-demo
wrote photo.jpg (5 segments removed, 1350 bytes removed)
wrote diagram.png (5 chunks removed, 252 bytes removed)
```

`--out DIR` writes new files into `DIR` (created if missing) and never replaces the input.
It refuses to proceed when an output name would resolve to the input itself, including
through a hard link or symlink, even with `--force`. An existing file in `DIR` is only
replaced with `--force`. Use `--in-place` to atomically replace the listed files instead;
a file with no sensitive metadata is left untouched in place (its modification time and
inode do not change). Existing permissions are preserved on rewritten files.

Stripping never decodes or re-encodes pixels. For JPEG, everything from the start of scan
to end of file is copied byte-for-byte; metadata APPn segments and COM segments before
the scan are dropped, while APP0 JFIF/JFXX, APP2 ICC profiles and structural segments are
kept. For PNG, only `tEXt`, `zTXt`, `iTXt`, `eXIf` and `tIME` chunks are dropped; every
other chunk, including `IHDR`, colour chunks, `pHYs`, `IDAT`, `IEND` and any trailing
bytes after `IEND`, is copied unchanged.

## PNG inspection

```console
$ exiffence inspect examples/diagram.png
examples/diagram.png: PNG 1x1, 342 bytes
  fields (6):
    Author                    Jane Example                                      PNG tEXt
    Comment                   Draft for the public post                         PNG zTXt
    Description               Block diagram of the upload flow                  PNG iTXt
    Software                  PhotoSuite 9.2                                    EXIF
    DateTime                  2026:07:14 18:31:05                               EXIF
    ModifyTime                2026-07-14 18:31:05 UTC                           PNG tIME
  findings (5):
    medium   png-text           Jane Example                                      PNG tEXt: Author
    medium   png-text           Draft for the public post                         PNG zTXt: Comment
    medium   png-text           Block diagram of the upload flow                  PNG iTXt: Description
    medium   timestamps         2026:07:14 18:31:05                               EXIF: DateTime
    medium   timestamps         2026-07-14 18:31:05 UTC                           PNG tIME: ModifyTime
  notes (2):
    info     exif-chunk         74 bytes                                          PNG eXIf: chunk
    info     software           PhotoSuite 9.2                                    EXIF: Software
  result: 5 sensitive findings; strip before sharing
```

`eXIf` chunks are parsed with the same EXIF reader as JPEG APP1. Text chunk payloads are
bounded to 1 MiB when decompressing `zTXt`/`iTXt`; a chunk that would expand further
becomes a warning instead of exhausting memory.

## What is recognised

JPEG segments walked from the SOI marker to the start of scan:

| Segment | Report | On strip |
| --- | --- | --- |
| APP0 JFIF / JFXX | `jfif` note with version and density | kept |
| APP1 Exif | EXIF fields, `gps-location`, `serial-number`, `author-or-owner`, `timestamps`, `comments` | removed |
| APP1 XMP | `xmp-metadata` plus decoded creator, rights, tool and date fields | removed |
| APP1 extended XMP | `xmp-metadata` finding | removed |
| APP2 ICC_PROFILE | `icc-profile` note with size and chunk numbering | kept |
| APP13 Photoshop IRB (`8BIM`) | `iptc-metadata` plus IPTC by-line, city and similar text fields | removed |
| COM | `comments` finding | removed |
| APP3–APP15 (other) | `other-app-segment` note with size | removed |
| DQT/DHT/DRI/SOF/SOS and later | structural, scan data preserved byte-for-byte | kept |

PNG chunks, after validating the signature and every chunk CRC:

| Chunk | Report | On strip |
| --- | --- | --- |
| `IHDR`, `PLTE`, `IDAT`, `IEND`, `pHYs`, ancillary chunks | structural or informational | kept |
| `tEXt`, `zTXt`, `iTXt` | `png-text` finding and decoded text fields | removed |
| `tIME` | `timestamps` finding | removed |
| `eXIf` | EXIF fields and findings, plus an `exif-chunk` note | removed |

EXIF parsing handles both TIFF byte orders (`II` and `MM`), IFD0, the Exif and GPS
sub-IFDs, signed and unsigned rationals, GPS degrees/minutes/seconds converted to decimal
with south/west negative, and GPS altitude with its below-sea-level reference. Entry
counts, value sizes, IFD nesting and loop offsets are bounded, so truncated or hostile
metadata produces a `malformed-metadata` warning rather than a crash or a hang.

## Install and run

```console
git clone https://github.com/davidpluharik-wq/exiffence.git
cd exiffence
python -m pip install .
exiffence inspect examples/photo.jpg
```

Python 3.9 or newer. No third-party runtime dependencies. Works offline; no network
access is ever attempted. You can also run it from a checkout without installing:

```console
python -m exiffence inspect examples/photo.jpg
```

## Commands and exit codes

```text
exiffence [--json] [--no-color] [--fail-on findings|never] COMMAND ...
exiffence inspect FILE...
exiffence strip FILE... (--out DIR | --in-place) [--force]
```

Global options may appear before or after the subcommand.

| Situation | Exit code |
| --- | --- |
| `inspect`: all files clean | 0 |
| `inspect`: sensitive findings present (default `--fail-on findings`) | 1 |
| `inspect`: any file missing, unreadable, unsupported, corrupt or over 256 MiB | 2 |
| `strip`: all listed files processed | 0 |
| `strip`: any error, including refused overwrite or corrupt input | 2 |

`inspect` keeps processing after an error in one file and reports each file's result;
the final exit code is 2 if any file failed. `strip` validates its output plan before
writing anything, then processes each file independently. In `--json` mode, stdout is a
single JSON document and nothing else; with text output, errors are included in the
report. A JPEG or PNG that fails structural validation (bad SOI or signature, truncated
segment or chunk, missing required PNG chunk, or a PNG CRC mismatch) is refused by both
commands, never "repaired".

## JSON output

`--json` keeps the same information as the text report in a stable shape.

`inspect --json`:

```json
{
  "command": "inspect",
  "version": "0.1.0",
  "files": [
    {
      "path": "examples/photo.jpg",
      "ok": true,
      "format": "jpeg",
      "width": 1,
      "height": 1,
      "size": 1697,
      "fields": [{"source": "EXIF", "name": "Make", "value": "Acme Camera Co."}],
      "findings": [
        {
          "code": "gps-location",
          "title": "GPS coordinates",
          "severity": "high",
          "sensitive": true,
          "source": "EXIF",
          "field": "GPSLatitude/GPSLongitude",
          "value": "50.087472, 14.421250, 255 m"
        }
      ],
      "finding_count": 20,
      "sensitive_count": 20,
      "note_count": 5,
      "clean": false
    }
  ],
  "summary": {
    "files": 1,
    "errors": 0,
    "clean": 0,
    "with_findings": 1,
    "sensitive_findings": 20
  }
}
```

A failed file entry is `{"path": "...", "ok": false, "error": "..."}`. The example above
is abbreviated; real arrays include every field and finding.

`strip --json` returns `command`, `version`, `in_place`, `out`, `files` and `summary`.
Each successful file entry has `path`, `ok`, `output`, `format`, `removed` (a list of
`{"kind", "bytes"}` with optional `detail`), `removed_count`, `removed_bytes`,
`input_bytes`, `output_bytes`, `changed` and `in_place`. The summary totals `files`,
`errors`, `succeeded`, `removed` and `removed_bytes`.

## Safety properties

- **No pixel decoding.** Only metadata containers and structural framing are parsed. JPEG
  scan data and PNG `IDAT` chunks are never rewritten.
- **Overwrite protection.** `--out` never writes into an input file. The check uses the
  resolved file identity, so a symlink or hard link pointing at the input is refused too,
  regardless of `--force`. `--force` only allows replacing a different existing file in
  the output directory.
- **Atomic writes.** New contents go to a temporary file in the destination directory,
  are flushed and synced, get the source permission bits, and are renamed into place.
- **Bounded work.** Files are capped at 256 MiB, PNG chunks are length-checked, EXIF IFD
  entry counts and value sizes are capped, and text decompression is capped.
- **Color and pipes.** ANSI color is only used on an interactive terminal, is disabled by
  `--no-color`, `NO_COLOR`, or `--json`, and never appears in JSON.

## Limitations

- Only JPEG and PNG are supported. HEIC, WebP, TIFF, GIF and RAW formats are rejected as
  unsupported with exit 2.
- Stripping removes every APPn segment except APP0 JFIF/JFXX and APP2 ICC, including
  vendor segments such as APP3–APP15. If a camera or workflow relies on a proprietary
  APPn segment, it will not survive stripping.
- ICC profiles are preserved because they affect color rendering, not privacy.
- EXIF thumbnails are not decoded or inspected separately; they live inside the Exif
  segment and are removed with it.
- No steganography, pixel-watermark, visual content or burnt-in text analysis is done.
  Review the visible image before publishing.
- Extended XMP packets are reported as a finding and removed, but their XML is not
  decoded into individual fields. Some IPTC datasets are surfaced as text fields; the
  full IPTC binary record is reported through `iptc-metadata` and removed.
- Malformed metadata that still allows the outer file to parse is reported as a warning
  and does not cause exit 1; structural corruption does cause exit 2.

## Development

```console
python -m unittest discover -s tests -t . -v
python tools/make_demo.py --check
python scripts/check_readme.py
ruff check . && ruff format --check .
```

The test suite builds its JPEG and PNG fixtures in memory (`tests/support.py`) and does
not need image libraries. `tools/make_demo.py` regenerates the two deterministic 1x1 demo
files in `examples/`; `--check` verifies they match the generator byte-for-byte.
`scripts/check_readme.py` re-runs each console block in this README against `examples/`
and fails on drift; the strip example is run into a fresh temporary directory, since its
output prints basenames only.

The demo files are: `examples/photo.jpg` (a baseline 1x1 JPEG with EXIF including GPS,
XMP, an ICC profile, IPTC and a comment) and `examples/diagram.png` (a 1x1 RGB PNG with
`tEXt`, `zTXt`, `iTXt`, `eXIf`, `tIME` and `pHYs` chunks). After stripping, `photo.jpg`
is 347 bytes and `diagram.png` is 90 bytes.

188 tests, MIT licensed. See [CHANGELOG.md](CHANGELOG.md) for release notes.

## License

MIT. See [LICENSE](LICENSE).
