'use strict';

/**
 * mime-peek core: identify a file from its magic bytes (the first few KB)
 * and compare the result against its filename extension.
 *
 * Pure functions, no I/O: the CLI reads at most HEAD_BYTES from disk and
 * hands the buffer here. Text sniffing (SVG / HTML / XML / JSON / plain
 * text) only ever looks at that same head slice.
 */

const HEAD_BYTES = 8192; // 8 KiB — enough for TAR's offset-257 magic too

// ---------------------------------------------------------------- helpers

function bytesAt(buf, offset, bytes) {
  if (buf.length < offset + bytes.length) return false;
  for (let i = 0; i < bytes.length; i++) {
    if (buf[offset + i] !== bytes[i]) return false;
  }
  return true;
}

function asciiAt(buf, offset, str) {
  if (buf.length < offset + str.length) return false;
  for (let i = 0; i < str.length; i++) {
    if (buf[offset + i] !== str.charCodeAt(i)) return false;
  }
  return true;
}

function asciiSlice(buf, start, end) {
  return buf.toString('latin1', start, Math.min(end, buf.length));
}

/** Fraction of bytes that look like printable text (tab/newline/CR/FF ok). */
function printableRatio(buf) {
  if (buf.length === 0) return 1;
  let printable = 0;
  for (const b of buf) {
    if (b === 0x09 || b === 0x0a || b === 0x0d || b === 0x0c) printable++;
    else if (b >= 0x20 && b !== 0x7f) printable++;
    // bytes >= 0x80 count as printable: likely UTF-8 multibyte sequences
  }
  return printable / buf.length;
}

function hasNul(buf) {
  return buf.includes(0);
}

/** Head of file as text, BOM and leading whitespace stripped, lowercased. */
function textHead(buf) {
  let s = buf.toString('utf8');
  if (s.charCodeAt(0) === 0xfeff) s = s.slice(1);
  return s.replace(/^\s+/, '');
}

// ------------------------------------------------------------ type table
// Each entry: id, human name, MIME, and a magic-byte matcher.
// Order matters: specific signatures before generic text sniffing.

const FTYP_BRANDS = [
  // [exact major brands, id, name, mime]
  [['avif', 'avis'], 'avif', 'AVIF image', 'image/avif'],
  [['heic', 'heix', 'hevc', 'hevx', 'heim', 'heis', 'hevm', 'hevs', 'mif1', 'mif2', 'msf1'],
    'heic', 'HEIC/HEIF image', 'image/heic'],
  [['qt  '], 'mov', 'QuickTime movie', 'video/quicktime'],
  [['M4A ', 'M4B ', 'M4P '], 'm4a', 'MPEG-4 audio', 'audio/mp4'],
];
// 3GPP brands are versioned (3gp4, 3gp5, 3g2a, ...), so match by prefix.
const FTYP_BRAND_PREFIXES = [['3gp', '3g2'], '3gp', '3GPP video', 'video/3gpp'];

function detectFtyp(buf) {
  if (!asciiAt(buf, 4, 'ftyp') || buf.length < 12) return null;
  const brand = asciiSlice(buf, 8, 12);
  const [prefixes, pid, pname, pmime] = FTYP_BRAND_PREFIXES;
  if (prefixes.some((p) => brand.startsWith(p))) {
    return { id: pid, name: pname, mime: pmime, notes: [`ISO-BMFF major brand "${brand.trim()}"`] };
  }
  for (const [brands, id, name, mime] of FTYP_BRANDS) {
    if (brands.includes(brand)) {
      return { id, name, mime, notes: [`ISO-BMFF major brand "${brand.trim()}"`] };
    }
  }
  return {
    id: 'mp4', name: 'MP4 video', mime: 'video/mp4',
    notes: [`ISO-BMFF major brand "${brand.trim()}"`],
  };
}

function detectPe(buf) {
  if (!asciiAt(buf, 0, 'MZ')) return null;
  // e_lfanew: offset of the PE header, stored at 0x3C.
  if (buf.length >= 0x40) {
    const peOffset = buf.readUInt32LE(0x3c);
    if (asciiAt(buf, peOffset, 'PE\0\0')) {
      return { id: 'pe', name: 'Windows PE executable', mime: 'application/vnd.microsoft.portable-executable', notes: [] };
    }
    if (peOffset >= buf.length) {
      return {
        id: 'pe', name: 'Windows PE/DOS executable (MZ)', mime: 'application/vnd.microsoft.portable-executable',
        notes: ['PE header lies beyond the bytes read; identified by MZ header only'],
      };
    }
  }
  return { id: 'pe', name: 'DOS/Windows executable (MZ)', mime: 'application/x-msdownload', notes: ['MZ header, no PE signature found'] };
}

const SIGNATURES = [
  { id: 'png', name: 'PNG image', mime: 'image/png',
    match: (b) => bytesAt(b, 0, [0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]) },
  { id: 'jpeg', name: 'JPEG image', mime: 'image/jpeg',
    match: (b) => bytesAt(b, 0, [0xff, 0xd8, 0xff]) },
  { id: 'gif', name: 'GIF image', mime: 'image/gif',
    match: (b) => asciiAt(b, 0, 'GIF87a') || asciiAt(b, 0, 'GIF89a') },
  { id: 'webp', name: 'WebP image', mime: 'image/webp',
    match: (b) => asciiAt(b, 0, 'RIFF') && asciiAt(b, 8, 'WEBP') },
  { id: 'wav', name: 'WAV audio', mime: 'audio/wav',
    match: (b) => asciiAt(b, 0, 'RIFF') && asciiAt(b, 8, 'WAVE') },
  { id: 'avi', name: 'AVI video', mime: 'video/x-msvideo',
    match: (b) => asciiAt(b, 0, 'RIFF') && asciiAt(b, 8, 'AVI ') },
  { id: 'bmp', name: 'BMP image', mime: 'image/bmp',
    // "BM" plus the reserved field (bytes 6-9) zeroed, to avoid false hits
    match: (b) => asciiAt(b, 0, 'BM') && bytesAt(b, 6, [0, 0, 0, 0]) },
  { id: 'tiff', name: 'TIFF image', mime: 'image/tiff',
    match: (b) => bytesAt(b, 0, [0x49, 0x49, 0x2a, 0x00]) || bytesAt(b, 0, [0x4d, 0x4d, 0x00, 0x2a]) },
  { id: 'ico', name: 'ICO icon', mime: 'image/x-icon',
    match: (b) => bytesAt(b, 0, [0x00, 0x00, 0x01, 0x00]) || bytesAt(b, 0, [0x00, 0x00, 0x02, 0x00]) },
  { id: 'pdf', name: 'PDF document', mime: 'application/pdf',
    match: (b) => asciiAt(b, 0, '%PDF-') },
  { id: 'zip', name: 'ZIP archive', mime: 'application/zip',
    match: (b) => bytesAt(b, 0, [0x50, 0x4b, 0x03, 0x04]) || // local file header
                  bytesAt(b, 0, [0x50, 0x4b, 0x05, 0x06]) || // empty archive
                  bytesAt(b, 0, [0x50, 0x4b, 0x07, 0x08]) }, // spanned archive
  { id: 'gzip', name: 'gzip archive', mime: 'application/gzip',
    match: (b) => bytesAt(b, 0, [0x1f, 0x8b]) },
  { id: 'bzip2', name: 'bzip2 archive', mime: 'application/x-bzip2',
    match: (b) => asciiAt(b, 0, 'BZh') && b.length >= 4 && b[3] >= 0x31 && b[3] <= 0x39 },
  { id: 'rar', name: 'RAR archive', mime: 'application/vnd.rar',
    match: (b) => bytesAt(b, 0, [0x52, 0x61, 0x72, 0x21, 0x1a, 0x07, 0x00]) ||
                  bytesAt(b, 0, [0x52, 0x61, 0x72, 0x21, 0x1a, 0x07, 0x01, 0x00]) },
  { id: '7z', name: '7-Zip archive', mime: 'application/x-7z-compressed',
    match: (b) => bytesAt(b, 0, [0x37, 0x7a, 0xbc, 0xaf, 0x27, 0x1c]) },
  { id: 'xz', name: 'XZ archive', mime: 'application/x-xz',
    match: (b) => bytesAt(b, 0, [0xfd, 0x37, 0x7a, 0x58, 0x5a, 0x00]) },
  { id: 'zstd', name: 'Zstandard archive', mime: 'application/zstd',
    match: (b) => bytesAt(b, 0, [0x28, 0xb5, 0x2f, 0xfd]) ||
                  // skippable frames: 0x184D2A50-5F little-endian
                  (b.length >= 4 && b[0] >= 0x50 && b[0] <= 0x5f && bytesAt(b, 1, [0x2a, 0x4d, 0x18])) },
  { id: 'tar', name: 'TAR archive', mime: 'application/x-tar',
    match: (b) => asciiAt(b, 257, 'ustar') },
  { id: 'mp3', name: 'MP3 audio', mime: 'audio/mpeg',
    match: (b) => asciiAt(b, 0, 'ID3') ||
      // MPEG audio frame sync: 11 sync bits, version != reserved, layer != reserved
      (b.length >= 2 && b[0] === 0xff && (b[1] & 0xe0) === 0xe0 &&
       ((b[1] >> 3) & 0x03) !== 0x01 && ((b[1] >> 1) & 0x03) !== 0x00) },
  { id: 'flac', name: 'FLAC audio', mime: 'audio/flac',
    match: (b) => asciiAt(b, 0, 'fLaC') },
  { id: 'ogg', name: 'Ogg media', mime: 'application/ogg',
    match: (b) => asciiAt(b, 0, 'OggS'),
    notes: ['Ogg container — codec (Vorbis/Opus/Theora) not determined from header'] },
  { id: 'ebml', name: 'Matroska/WebM media', mime: 'video/x-matroska',
    match: (b) => bytesAt(b, 0, [0x1a, 0x45, 0xdf, 0xa3]) },
  { id: 'elf', name: 'ELF executable', mime: 'application/x-elf',
    match: (b) => bytesAt(b, 0, [0x7f, 0x45, 0x4c, 0x46]) },
  { id: 'sqlite', name: 'SQLite database', mime: 'application/vnd.sqlite3',
    match: (b) => asciiAt(b, 0, 'SQLite format 3\0') },
  { id: 'wasm', name: 'WebAssembly module', mime: 'application/wasm',
    match: (b) => bytesAt(b, 0, [0x00, 0x61, 0x73, 0x6d]) },
];

// Mach-O magics. 0xCAFEBABE is shared with Java .class files; the
// extension breaks the tie, so this is resolved in detect() not the table.
const MACHO_MAGICS = [
  [0xfe, 0xed, 0xfa, 0xce], [0xce, 0xfa, 0xed, 0xfe], // 32-bit
  [0xfe, 0xed, 0xfa, 0xcf], [0xcf, 0xfa, 0xed, 0xfe], // 64-bit
  [0xca, 0xfe, 0xba, 0xbf], [0xbf, 0xba, 0xfe, 0xca], // fat 64-bit
];

// ------------------------------------------------------- text sniffing

function detectText(buf, fileSize) {
  if (hasNul(buf)) {
    // UTF-16 text is full of NULs; a BOM gives it away.
    if (bytesAt(buf, 0, [0xff, 0xfe]) || bytesAt(buf, 0, [0xfe, 0xff])) {
      return { id: 'text', name: 'Text (UTF-16)', mime: 'text/plain', notes: [] };
    }
    return null;
  }
  if (printableRatio(buf) < 0.95) return null;

  const head = textHead(buf);
  const lower = head.toLowerCase();

  if (lower.startsWith('<!doctype html') || lower.startsWith('<html')) {
    return { id: 'html', name: 'HTML document', mime: 'text/html', notes: [] };
  }
  if (lower.startsWith('<svg') || (lower.startsWith('<?xml') && lower.includes('<svg'))) {
    return { id: 'svg', name: 'SVG image', mime: 'image/svg+xml', notes: [] };
  }
  if (lower.startsWith('<?xml')) {
    return { id: 'xml', name: 'XML document', mime: 'application/xml', notes: [] };
  }
  if (head.startsWith('{') || head.startsWith('[')) {
    if (fileSize <= buf.length) {
      // Whole file is in hand: only call it JSON if it actually parses.
      try {
        JSON.parse(head);
        return { id: 'json', name: 'JSON document', mime: 'application/json', notes: [] };
      } catch { /* fall through to plain text */ }
    } else {
      return {
        id: 'json', name: 'JSON document', mime: 'application/json',
        notes: ['large file: JSON judged from the first 8 KiB only, not fully parsed'],
      };
    }
  }
  return { id: 'text', name: 'Plain text', mime: 'text/plain', notes: [] };
}

// ------------------------------------------------------------ detection

/**
 * Identify the content of `buf` (the head of a file).
 * `extension` (lowercase, no dot) only breaks the Mach-O/.class tie.
 * Returns { id, name, mime, notes }.
 */
function detect(buf, { fileSize = buf.length, extension = null } = {}) {
  if (fileSize === 0 || buf.length === 0) {
    return { id: 'empty', name: 'Empty file', mime: 'application/x-empty', notes: [] };
  }

  const ftyp = detectFtyp(buf);
  if (ftyp) return ftyp;

  const pe = detectPe(buf);
  if (pe) return pe;

  if (bytesAt(buf, 0, [0xca, 0xfe, 0xba, 0xbe])) {
    if (extension === 'class') {
      return { id: 'class', name: 'Java class file', mime: 'application/java-vm', notes: [] };
    }
    return {
      id: 'macho', name: 'Mach-O executable (fat)', mime: 'application/x-mach-binary',
      notes: ['0xCAFEBABE is also the Java .class magic; no .class extension, so Mach-O fat binary assumed'],
    };
  }
  if (MACHO_MAGICS.some((m) => bytesAt(buf, 0, m))) {
    return { id: 'macho', name: 'Mach-O executable', mime: 'application/x-mach-binary', notes: [] };
  }

  for (const sig of SIGNATURES) {
    if (sig.match(buf)) {
      return { id: sig.id, name: sig.name, mime: sig.mime, notes: sig.notes ? [...sig.notes] : [] };
    }
  }

  const text = detectText(buf, fileSize);
  if (text) return text;

  return { id: 'unknown', name: 'Unknown binary', mime: 'application/octet-stream', notes: [] };
}

// ------------------------------------------------- extension expectations

// Extensions whose content is a ZIP container: header alone cannot prove
// the inner format, so a ZIP header is a match with an explanatory note.
const ZIP_CONTAINER_EXTS = new Set([
  'docx', 'xlsx', 'pptx', 'odt', 'ods', 'odp', 'epub', 'jar', 'war', 'ear',
  'apk', 'ipa', 'cbz', 'vsix', 'nupkg', 'whl', 'egg',
]);

const TEXT_EXTS = [
  'txt', 'text', 'md', 'markdown', 'csv', 'tsv', 'log', 'ini', 'cfg', 'conf',
  'toml', 'yaml', 'yml', 'js', 'mjs', 'cjs', 'ts', 'tsx', 'jsx', 'py', 'rb',
  'go', 'rs', 'java', 'c', 'h', 'cpp', 'hpp', 'cs', 'php', 'css', 'scss',
  'sh', 'bash', 'zsh', 'fish', 'ps1', 'bat', 'cmd', 'sql', 'env', 'pem',
  'crt', 'key', 'gitignore', 'dockerignore', 'editorconfig',
];

// extension -> acceptable detected ids
const EXT_EXPECTED = {
  png: ['png'], jpg: ['jpeg'], jpeg: ['jpeg'], jfif: ['jpeg'],
  gif: ['gif'], webp: ['webp'], bmp: ['bmp'], dib: ['bmp'],
  tif: ['tiff'], tiff: ['tiff'], ico: ['ico'], cur: ['ico'],
  avif: ['avif'], heic: ['heic'], heif: ['heic'], svg: ['svg'],
  pdf: ['pdf'], zip: ['zip'], gz: ['gzip'], tgz: ['gzip'], bz2: ['bzip2'],
  rar: ['rar'], '7z': ['7z'], xz: ['xz'], zst: ['zstd'], tar: ['tar'],
  mp4: ['mp4'], m4v: ['mp4'], mov: ['mov'], m4a: ['m4a', 'mp4'],
  '3gp': ['3gp', 'mp4'], avi: ['avi'], webm: ['ebml'], mkv: ['ebml'],
  mp3: ['mp3'], wav: ['wav'], wave: ['wav'], flac: ['flac'],
  ogg: ['ogg'], oga: ['ogg'], opus: ['ogg'], ogv: ['ogg'], ogx: ['ogg'],
  exe: ['pe'], dll: ['pe'], sys: ['pe'], com: ['pe'], msi: ['pe'],
  elf: ['elf'], so: ['elf', 'macho'], o: ['elf', 'macho'], dylib: ['macho'],
  class: ['class'], wasm: ['wasm'],
  sqlite: ['sqlite'], sqlite3: ['sqlite'], db: ['sqlite'],
  json: ['json'], html: ['html'], htm: ['html'], xml: ['xml', 'svg'],
};
for (const ext of TEXT_EXTS) EXT_EXPECTED[ext] = ['text'];
for (const ext of ZIP_CONTAINER_EXTS) EXT_EXPECTED[ext] = ['zip'];

// Extensionless files that are conventionally plain text.
const TEXT_BASENAMES = new Set([
  'dockerfile', 'makefile', 'readme', 'license', 'licence', 'authors',
  'changelog', 'notice', 'copying', 'install', 'news', 'todo',
]);

/** Lowercase extension without dot, or null. ".gitignore" -> "gitignore". */
function extensionOf(filename) {
  const base = filename.split(/[\\/]/).pop();
  const dot = base.lastIndexOf('.');
  if (dot === -1) return null;
  if (dot === 0) return base.slice(1).toLowerCase() || null; // dotfile
  return base.slice(dot + 1).toLowerCase() || null;
}

/**
 * Full assessment of one file head.
 * Returns { size, extension, detected: {id,name,mime}, match, notes, warnings }
 * match is true / false, or null when there is nothing to compare against
 * (no extension, or an extension mime-peek does not know).
 */
function assess(buf, { fileSize = buf.length, filename = '' } = {}) {
  const extension = extensionOf(filename);
  const detected = detect(buf, { fileSize, extension });
  const notes = [...detected.notes];
  const warnings = [];

  // Compound tarball extensions: the outer layer is what the header shows.
  const lowerName = filename.toLowerCase();
  const tarball = /\.(tar\.(gz|xz|bz2|zst)|tgz)$/.exec(lowerName);

  let expected = null;
  if (tarball) {
    expected = { gz: ['gzip'], xz: ['xz'], zst: ['zstd'], bz2: ['bzip2'] }[tarball[2] || 'gz'];
    notes.push('tarball: only the outer compression layer is visible in the header');
  } else if (extension && EXT_EXPECTED[extension]) {
    expected = EXT_EXPECTED[extension];
  } else if (!extension && TEXT_BASENAMES.has(lowerName.split(/[\\/]/).pop())) {
    expected = ['text'];
  }

  let match = null;
  if (expected) {
    match = expected.includes(detected.id);
    if (match && extension && ZIP_CONTAINER_EXTS.has(extension)) {
      notes.push(`ZIP container — header confirms ZIP, not that the contents are really .${extension}`);
    }
    if (!match) {
      warnings.push(
        `extension .${extension} suggests ${expected.join('/')}, but the content is ${detected.name} (${detected.mime})`,
      );
    }
  } else if (extension) {
    notes.push(`extension .${extension} is not one mime-peek knows; no match check`);
  } else {
    notes.push('no extension; nothing to compare against');
  }

  if (detected.id === 'unknown') warnings.push('content type not recognised from its header');
  if (detected.id === 'empty') warnings.push('file is empty');

  return {
    size: fileSize,
    extension,
    detected: { id: detected.id, name: detected.name, mime: detected.mime },
    match,
    notes,
    warnings,
  };
}

/** True when --check should fail for this assessment. */
function checkFails(result) {
  return result.match === false ||
    result.detected.id === 'unknown' ||
    result.detected.id === 'empty';
}

module.exports = { HEAD_BYTES, detect, assess, checkFails, extensionOf };
