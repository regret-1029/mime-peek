---
name: mime-peek
description: Identify what a file really is from its magic bytes (first 8 KiB) and compare against its extension — catch renamed/disguised files (PNG named .jpg, executable named .png, fake PDFs). Use when a user asks what type a file actually is, whether an upload/attachment matches its extension, or wants to audit a folder for mismatched files. Supports --json, --check (CI gate, exit 1 on mismatch/unknown/empty), and --recursive.
---

# mime-peek

Zero-dependency Node (>= 18) CLI. No install, no network, reads only the
first 8 KiB of each file — safe on huge files.

## Usage

```bash
node bin/mime-peek.js [--json] [--check] [--recursive] <file ...>
```

- Default output: one block per file — `[ok]` / `[MISMATCH]` / `[unknown]` /
  `[empty]` tag, detected type + MIME, size, extension, match verdict,
  notes and warnings; a summary line when checking several files.
- `--json` for machine-readable results (`detected.id/name/mime`, `match`
  true/false/null, `notes`, `warnings`).
- `--check` exits 1 on any extension/content mismatch, unknown type, or
  empty file — use it as a gate over upload/attachment folders.
- `-r` / `--recursive` walks directories; without it a directory is an
  error (exit 2). Exit codes: 0 ok, 1 `--check` failure, 2 usage/I/O error.

## Recognises

PNG/JPEG/GIF/WebP/BMP/TIFF/ICO/AVIF/HEIC, PDF, ZIP/gzip/bzip2/RAR/7z/XZ/
Zstandard/TAR, MP4/MOV/M4A/3GP (ftyp brand), Matroska/WebM, AVI, MP3/WAV/
FLAC/Ogg, Windows PE, ELF, Mach-O, Java class, WASM, SQLite — plus text
sniffing for SVG/HTML/XML/JSON/plain text (first 8 KiB).

ZIP-container extensions (.docx/.xlsx/.jar/.epub/.apk…) match a ZIP header
with a caveat note; tarballs (.tar.gz/.tgz/…) check the outer layer;
`match: null` means no/unknown extension — not a failure by itself.

## Caveats to relay

Header-only identification: catches renaming and disguise, not corruption
or malware. A valid header with garbage after it still reads as that type.
