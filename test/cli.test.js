'use strict';

const { test, before, after } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { spawnSync } = require('node:child_process');

const BIN = path.join(__dirname, '..', 'bin', 'mime-peek.js');
const PNG = Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a, 0, 0, 0, 0]);
const JPEG = Buffer.from([0xff, 0xd8, 0xff, 0xe0, 0, 0, 0, 0]);

let dir;
before(() => {
  dir = fs.mkdtempSync(path.join(os.tmpdir(), 'mime-peek-test-'));
  fs.writeFileSync(path.join(dir, 'real.png'), PNG);
  fs.writeFileSync(path.join(dir, 'fake.jpg'), PNG); // PNG in JPEG clothing
  fs.writeFileSync(path.join(dir, 'photo.jpg'), JPEG);
  fs.writeFileSync(path.join(dir, 'empty.png'), '');
  fs.mkdirSync(path.join(dir, 'sub'));
  fs.writeFileSync(path.join(dir, 'sub', 'nested.png'), PNG);
});
after(() => fs.rmSync(dir, { recursive: true, force: true }));

function run(...args) {
  return spawnSync(process.execPath, [BIN, ...args], { encoding: 'utf8' });
}

test('human output names the real type and the mismatch', () => {
  const { status, stdout } = run(path.join(dir, 'fake.jpg'));
  assert.equal(status, 0); // no --check: report only
  assert.match(stdout, /\[MISMATCH\]/);
  assert.match(stdout, /PNG image \(image\/png\)/);
  assert.match(stdout, /DOES NOT match extension/);
});

test('--check exits 1 on mismatch, 0 when everything matches', () => {
  assert.equal(run('--check', path.join(dir, 'fake.jpg')).status, 1);
  assert.equal(run('--check', path.join(dir, 'real.png'), path.join(dir, 'photo.jpg')).status, 0);
  assert.equal(run('--check', path.join(dir, 'empty.png')).status, 1);
});

test('--json emits a parseable array with match flags', () => {
  const { status, stdout } = run('--json', path.join(dir, 'real.png'), path.join(dir, 'fake.jpg'));
  assert.equal(status, 0);
  const results = JSON.parse(stdout);
  assert.equal(results.length, 2);
  assert.equal(results[0].detected.id, 'png');
  assert.equal(results[0].match, true);
  assert.equal(results[1].detected.mime, 'image/png');
  assert.equal(results[1].extension, 'jpg');
  assert.equal(results[1].match, false);
  assert.ok(results[1].warnings.length > 0);
});

test('directories need --recursive; with it, nested files are found', () => {
  const refused = run(dir);
  assert.equal(refused.status, 2);
  assert.match(refused.stderr, /--recursive/);

  const { status, stdout } = run('--recursive', '--json', dir);
  assert.equal(status, 0);
  const paths = JSON.parse(stdout).map((r) => path.basename(r.path)).sort();
  assert.deepEqual(paths, ['empty.png', 'fake.jpg', 'nested.png', 'photo.jpg', 'real.png']);
});

test('missing file is an I/O error (exit 2), other files still reported', () => {
  const { status, stdout, stderr } = run(path.join(dir, 'nope.png'), path.join(dir, 'real.png'));
  assert.equal(status, 2);
  assert.match(stderr, /\[error\]/);
  assert.match(stdout, /real\.png/);
});

test('usage errors exit 2; --help and --version exit 0', () => {
  assert.equal(run().status, 2);
  assert.equal(run('--bogus').status, 2);
  assert.equal(run('--help').status, 0);
  assert.match(run('--version').stdout, /^\d+\.\d+\.\d+/);
});

test('only the head is read: a large file with a PNG header works', () => {
  const big = path.join(dir, 'big.png');
  const fd = fs.openSync(big, 'w');
  fs.writeSync(fd, PNG, 0);
  fs.ftruncateSync(fd, 64 * 1024 * 1024); // 64 MiB sparse tail
  fs.closeSync(fd);
  const { status, stdout } = run('--json', big);
  assert.equal(status, 0);
  const [result] = JSON.parse(stdout);
  assert.equal(result.detected.id, 'png');
  assert.equal(result.size, 64 * 1024 * 1024);
});
