# mime-peek

**What is this file, really?** A zero-dependency Node CLI (Node ≥ 18) that
identifies files by their **magic bytes** — the signature in the file header —
and compares the result against the filename extension, flagging renamed or
disguised files.

Extensions lie. A `photo.jpg` can be a PNG, an uploaded `avatar.png` can be a
Windows executable, and a `report.pdf` can be anything at all. mime-peek reads
only the **first 8 KiB** of each file (huge files are never read whole) and
tells you what the content actually is.

## Usage

```bash
node bin/mime-peek.js [--json] [--check] [--recursive] <file ...>
# or, once installed/linked:  mime-peek ...
```

| Option | Meaning |
| --- | --- |
| `--json` | Machine-readable JSON array, one object per file |
| `--check` | Exit 1 if any extension mismatches the content, or a type is unknown / a file is empty — a CI gate for upload folders |
| `-r`, `--recursive` | Walk directories recursively (without it, a directory argument is an error) |
| `-h`, `--help` / `--version` | Help / version |

Exit codes: `0` ok · `1` `--check` failure · `2` usage or I/O error.

## Example

`examples/fake.jpg` is a PNG wearing a JPEG name:

```console
$ node bin/mime-peek.js examples/real.png examples/fake.jpg
[ok] examples/real.png
  detected: PNG image (image/png) · size: 68 B (68 bytes) · extension: .png · matches extension
[MISMATCH] examples/fake.jpg
  detected: PNG image (image/png) · size: 68 B (68 bytes) · extension: .jpg · DOES NOT match extension
  warning: extension .jpg suggests jpeg, but the content is PNG image (image/png)

2 file(s) checked, 1 mismatch(es), 0 unknown/empty, 0 error(s)

$ node bin/mime-peek.js --check uploads/* && echo clean   # CI gate
```

JSON output:

```console
$ node bin/mime-peek.js --json examples/fake.jpg
[
  {
    "path": "examples/fake.jpg",
    "size": 68,
    "extension": "jpg",
    "detected": {
      "id": "png",
      "name": "PNG image",
      "mime": "image/png"
    },
    "match": false,
    "notes": [],
    "warnings": [
      "extension .jpg suggests jpeg, but the content is PNG image (image/png)"
    ]
  }
]
```

`match` is `true` / `false`, or `null` when there is nothing to compare
against (no extension, or an extension mime-peek doesn't know — that alone
never fails `--check`).

## What it recognises

By magic bytes:

- **Images** — PNG, JPEG, GIF, WebP, BMP, TIFF, ICO, AVIF, HEIC/HEIF
- **Documents** — PDF
- **Archives** — ZIP, gzip, bzip2, RAR, 7z, XZ, Zstandard, TAR
  (magic at offset 257)
- **Media** — MP4 / MOV / M4A / 3GP (ISO-BMFF `ftyp` major brand),
  Matroska/WebM, AVI, MP3 (ID3 or frame sync), WAV, FLAC, Ogg
- **Executables & data** — Windows PE (`MZ` + `PE\0\0` at `e_lfanew`),
  ELF, Mach-O (incl. fat), Java `.class`, WebAssembly, SQLite

By text sniffing of the first 8 KiB:

- **SVG** (`<svg`, with or without the XML declaration), **HTML**, **XML**
- **JSON** — small files must actually parse; large files are judged from
  the head and say so in a note
- **Plain text** — UTF-8 printable ratio (CJK counts as printable),
  UTF-16 via BOM

Smart extension handling:

- **ZIP containers** — `.docx` / `.xlsx` / `.pptx` / `.epub` / `.jar` /
  `.apk` … match a ZIP header, with a note that the header confirms ZIP,
  not the inner format.
- **Tarballs** — `src.tar.gz` / `.tgz` / `.tar.xz` / `.tar.bz2` /
  `.tar.zst` check the outer compression layer the header actually shows.
- **Ambiguous magic** — `0xCAFEBABE` is both Mach-O fat and Java `.class`;
  the extension breaks the tie.
- **Extensionless text files** — `Dockerfile`, `Makefile`, `README`,
  `LICENSE` … are expected to be plain text.
- Compound disguises like `photo.jpg.exe` are judged by the final
  extension, so an executable in picture clothing is caught.

## Library use

```js
const { assess, detect, HEAD_BYTES } = require('./src/detect');

const head = /* first HEAD_BYTES bytes of the file */;
assess(head, { fileSize, filename: 'photo.jpg' });
// { size, extension, detected: { id, name, mime }, match, notes, warnings }
```

## Limits (honest ones)

- Header-only: a file with a valid PNG header and garbage after it still
  reads as PNG. This catches renaming/disguise, not corruption or malware.
- ZIP-container and Ogg codec details can't be proven from the header;
  the output says so instead of guessing.
- Text sniffing sees 8 KiB: a text file that turns binary later, or JSON
  that breaks after the head, won't be caught.

## Tests

```bash
node --test   # 51 tests: constructed headers for every format,
              # mismatches, --check exit codes, JSON, recursion,
              # empty/unknown, large-file head-only reading
```

## License

MIT
