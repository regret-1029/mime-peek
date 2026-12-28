'use strict';

const { test } = require('node:test');
const assert = require('node:assert/strict');
const { detect, assess, checkFails, extensionOf } = require('../src/detect');

/** Buffer from a byte array, padded with zeros to `length`. */
function head(bytes, length = 64) {
  const buf = Buffer.alloc(Math.max(length, bytes.length));
  Buffer.from(bytes).copy(buf);
  return buf;
}
const ascii = (s) => [...Buffer.from(s, 'latin1')];
/** ISO-BMFF header: box size + "ftyp" + major brand. */
const ftyp = (brand) => head([0, 0, 0, 0x18, ...ascii('ftyp'), ...ascii(brand.padEnd(4, ' '))]);

const CASES = [
  ['png', head([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]), 'photo.png'],
  ['jpeg', head([0xff, 0xd8, 0xff, 0xe0]), 'photo.jpg'],
  ['gif', head(ascii('GIF89a')), 'anim.gif'],
  ['webp', head([...ascii('RIFF'), 0x24, 0, 0, 0, ...ascii('WEBP')]), 'img.webp'],
  ['bmp', head(ascii('BM')), 'img.bmp'],
  ['tiff', head([0x49, 0x49, 0x2a, 0x00]), 'scan.tiff'],
  ['ico', head([0x00, 0x00, 0x01, 0x00]), 'favicon.ico'],
  ['pdf', head(ascii('%PDF-1.7\n')), 'doc.pdf'],
  ['zip', head([0x50, 0x4b, 0x03, 0x04]), 'archive.zip'],
  ['gzip', head([0x1f, 0x8b, 0x08]), 'archive.gz'],
  ['bzip2', head(ascii('BZh9')), 'archive.bz2'],
  ['rar', head([0x52, 0x61, 0x72, 0x21, 0x1a, 0x07, 0x01, 0x00]), 'archive.rar'],
  ['7z', head([0x37, 0x7a, 0xbc, 0xaf, 0x27, 0x1c]), 'archive.7z'],
  ['xz', head([0xfd, 0x37, 0x7a, 0x58, 0x5a, 0x00]), 'archive.xz'],
  ['zstd', head([0x28, 0xb5, 0x2f, 0xfd]), 'archive.zst'],
  ['mp4', ftyp('isom'), 'movie.mp4'],
  ['mov', ftyp('qt  '), 'movie.mov'],
  ['avif', ftyp('avif'), 'img.avif'],
  ['heic', ftyp('heic'), 'img.heic'],
  ['m4a', ftyp('M4A '), 'song.m4a'],
  ['mp3', head(ascii('ID3\x03\x00')), 'song.mp3'],
  ['mp3', head([0xff, 0xfb, 0x90, 0x00]), 'song.mp3'], // bare frame sync
  ['wav', head([...ascii('RIFF'), 0x24, 0, 0, 0, ...ascii('WAVE')]), 'sound.wav'],
  ['flac', head(ascii('fLaC')), 'song.flac'],
  ['ogg', head(ascii('OggS')), 'song.ogg'],
  ['elf', head([0x7f, 0x45, 0x4c, 0x46, 0x02]), 'program.elf'],
  ['sqlite', head(ascii('SQLite format 3\0')), 'data.sqlite3'],
  ['wasm', head([0x00, 0x61, 0x73, 0x6d, 0x01]), 'mod.wasm'],
  ['macho', head([0xcf, 0xfa, 0xed, 0xfe]), 'lib.dylib'],
];

for (const [id, buf, filename] of CASES) {
  test(`detects ${id} (${filename}) and matches its extension`, () => {
    const result = assess(buf, { filename });
    assert.equal(result.detected.id, id);
    assert.equal(result.match, true, JSON.stringify(result));
    assert.equal(checkFails(result), false);
  });
}

test('TAR magic lives at offset 257', () => {
  const buf = Buffer.alloc(1024);
  buf.write('ustar', 257, 'latin1');
  const result = assess(buf, { filename: 'backup.tar' });
  assert.equal(result.detected.id, 'tar');
  assert.equal(result.match, true);
});

test('PE: MZ header plus PE signature at e_lfanew', () => {
  const buf = Buffer.alloc(512);
  buf.write('MZ', 0, 'latin1');
  buf.writeUInt32LE(0x80, 0x3c);
  buf.write('PE\0\0', 0x80, 'latin1');
  const result = assess(buf, { filename: 'setup.exe' });
  assert.equal(result.detected.id, 'pe');
  assert.equal(result.match, true);
});

test('0xCAFEBABE: .class extension breaks the Mach-O tie', () => {
  const buf = head([0xca, 0xfe, 0xba, 0xbe]);
  assert.equal(assess(buf, { filename: 'Main.class' }).detected.id, 'class');
  assert.equal(assess(buf, { filename: 'universal-binary' }).detected.id, 'macho');
});

test('mismatch: PNG content renamed to .jpg is flagged', () => {
  const buf = head([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]);
  const result = assess(buf, { filename: 'photo.jpg' });
  assert.equal(result.detected.id, 'png');
  assert.equal(result.match, false);
  assert.match(result.warnings[0], /extension \.jpg suggests jpeg, but the content is PNG/);
  assert.equal(checkFails(result), true);
});

test('mismatch: executable disguised as .png is flagged', () => {
  const buf = Buffer.alloc(512);
  buf.write('MZ', 0, 'latin1');
  buf.writeUInt32LE(0x80, 0x3c);
  buf.write('PE\0\0', 0x80, 'latin1');
  const result = assess(buf, { filename: 'cute-cat.png' });
  assert.equal(result.detected.id, 'pe');
  assert.equal(result.match, false);
});

test('ZIP-container extensions match a ZIP header, with a caveat note', () => {
  const buf = head([0x50, 0x4b, 0x03, 0x04]);
  for (const name of ['report.docx', 'sheet.xlsx', 'app.jar', 'book.epub']) {
    const result = assess(buf, { filename: name });
    assert.equal(result.detected.id, 'zip', name);
    assert.equal(result.match, true, name);
    assert.ok(result.notes.some((n) => n.includes('ZIP container')), name);
  }
});

test('tarball compound extensions check the outer layer', () => {
  const gz = head([0x1f, 0x8b, 0x08]);
  assert.equal(assess(gz, { filename: 'src.tar.gz' }).match, true);
  assert.equal(assess(gz, { filename: 'src.tgz' }).match, true);
  assert.equal(assess(gz, { filename: 'src.tar.xz' }).match, false);
});

test('SVG is sniffed from XML text, with or without the XML declaration', () => {
  const bare = Buffer.from('<svg xmlns="http://www.w3.org/2000/svg"></svg>');
  const declared = Buffer.from('<?xml version="1.0"?>\n<svg></svg>');
  assert.equal(assess(bare, { filename: 'icon.svg' }).detected.id, 'svg');
  assert.equal(assess(declared, { filename: 'icon.svg' }).match, true);
  // ...and an SVG renamed to .png is a mismatch, not a pass
  assert.equal(assess(bare, { filename: 'icon.png' }).match, false);
});

test('JSON: small files must actually parse; large files judged by head', () => {
  const good = Buffer.from('{"a": 1}');
  assert.equal(assess(good, { filename: 'data.json' }).detected.id, 'json');

  const broken = Buffer.from('{not json at all');
  const brokenResult = assess(broken, { filename: 'data.json' });
  assert.equal(brokenResult.detected.id, 'text');
  assert.equal(brokenResult.match, false);

  const headOnly = Buffer.from('[{"id": 1}, {"id": 2},');
  const large = assess(headOnly, { fileSize: 50_000_000, filename: 'big.json' });
  assert.equal(large.detected.id, 'json');
  assert.ok(large.notes.some((n) => n.includes('8 KiB')));
});

test('plain text: UTF-8 (incl. CJK) passes, binary does not', () => {
  const text = Buffer.from('hello world\n你好，世界\n'.repeat(20), 'utf8');
  const result = assess(text, { filename: 'notes.txt' });
  assert.equal(result.detected.id, 'text');
  assert.equal(result.match, true);

  const binary = Buffer.from([0x01, 0x02, 0x00, 0x03, 0x04, 0x00, 0x05]);
  assert.equal(assess(binary, { filename: 'notes.txt' }).detected.id, 'unknown');
});

test('HTML and XML are sniffed from text', () => {
  assert.equal(detect(Buffer.from('<!DOCTYPE html><html></html>')).id, 'html');
  assert.equal(detect(Buffer.from('<?xml version="1.0"?><root/>')).id, 'xml');
});

test('empty and unknown files fail --check', () => {
  const empty = assess(Buffer.alloc(0), { fileSize: 0, filename: 'x.png' });
  assert.equal(empty.detected.id, 'empty');
  assert.equal(checkFails(empty), true);

  const unknown = assess(head([0xde, 0xad, 0xbe, 0xef, 0x00, 0x01]), { filename: 'x.bin' });
  assert.equal(unknown.detected.id, 'unknown');
  assert.equal(unknown.match, null); // .bin is not an extension we judge
  assert.equal(checkFails(unknown), true);
});

test('no extension / unknown extension: match is null, not a failure', () => {
  const png = head([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]);
  const noExt = assess(png, { filename: 'screenshot' });
  assert.equal(noExt.match, null);
  assert.equal(checkFails(noExt), false);

  const oddExt = assess(png, { filename: 'screenshot.xyz123' });
  assert.equal(oddExt.match, null);
  assert.ok(oddExt.notes.some((n) => n.includes('not one mime-peek knows')));
});

test('extensionOf handles dotfiles, paths and case', () => {
  assert.equal(extensionOf('Photo.JPG'), 'jpg');
  assert.equal(extensionOf('/a/b/archive.tar.gz'), 'gz');
  assert.equal(extensionOf('.gitignore'), 'gitignore');
  assert.equal(extensionOf('Makefile'), null);
  assert.equal(extensionOf('trailing.'), null);
});

test('extensionless Dockerfile/README are expected to be text', () => {
  const text = Buffer.from('FROM node:20\n');
  assert.equal(assess(text, { filename: 'Dockerfile' }).match, true);
  const png = head([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]);
  assert.equal(assess(png, { filename: 'README' }).match, false);
});
