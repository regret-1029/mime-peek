#!/usr/bin/env node
'use strict';

/**
 * mime-peek — what is this file, really?
 *
 * Identifies files by their magic bytes (first 8 KiB only, so huge files
 * are never read whole) and compares the result with the filename
 * extension, flagging renamed / disguised files.
 *
 * Exit codes: 0 ok · 1 --check found a mismatch/unknown/empty file ·
 *             2 usage or I/O error
 */

const fs = require('node:fs');
const path = require('node:path');
const { HEAD_BYTES, assess, checkFails } = require('../src/detect');

const VERSION = require('../package.json').version;

const HELP = `mime-peek ${VERSION} — identify files by magic bytes, catch renamed/disguised files

Usage:
  mime-peek [--json] [--check] [--recursive] <file ...>

Options:
  --json        machine-readable JSON output (array, one object per file)
  --check       exit 1 if any file's extension mismatches its content,
                or its type is unknown / the file is empty (CI gate)
  -r, --recursive
                walk directories recursively (without it, a directory
                argument is an error)
  -h, --help    show this help
  --version     show version

Only the first ${HEAD_BYTES / 1024} KiB of each file is read.

Examples:
  mime-peek photo.jpg                 # is it really a JPEG?
  mime-peek --check uploads/*         # fail CI on disguised uploads
  mime-peek -r --json ./downloads     # audit a whole folder

Exit codes: 0 ok, 1 --check failure, 2 usage or I/O error.`;

/** Read at most HEAD_BYTES from the start of a file. */
function readHead(file) {
  const fd = fs.openSync(file, 'r');
  try {
    const buf = Buffer.alloc(HEAD_BYTES);
    const bytesRead = fs.readSync(fd, buf, 0, HEAD_BYTES, 0);
    return buf.subarray(0, bytesRead);
  } finally {
    fs.closeSync(fd);
  }
}

/** Expand arguments into a flat file list; collect I/O errors separately. */
function collectFiles(inputs, recursive) {
  const files = [];
  const errors = [];
  const walk = (dir) => {
    let entries;
    try {
      entries = fs.readdirSync(dir, { withFileTypes: true });
    } catch (err) {
      errors.push({ path: dir, error: err.message });
      return;
    }
    entries.sort((a, b) => a.name.localeCompare(b.name));
    for (const entry of entries) {
      const full = path.join(dir, entry.name);
      if (entry.isDirectory()) walk(full); // symlinked dirs are not followed
      else if (entry.isFile() || entry.isSymbolicLink()) files.push(full);
    }
  };

  for (const input of inputs) {
    let stat;
    try {
      stat = fs.statSync(input);
    } catch (err) {
      errors.push({ path: input, error: err.message });
      continue;
    }
    if (stat.isDirectory()) {
      if (recursive) walk(input);
      else errors.push({ path: input, error: 'is a directory (use --recursive to walk it)' });
    } else if (stat.isFile()) {
      files.push(input);
    } else {
      errors.push({ path: input, error: 'not a regular file' });
    }
  }
  return { files, errors };
}

function inspect(file) {
  const { size } = fs.statSync(file);
  const head = size === 0 ? Buffer.alloc(0) : readHead(file);
  return { path: file, ...assess(head, { fileSize: size, filename: path.basename(file) }) };
}

function humanSize(bytes) {
  if (bytes < 1024) return `${bytes} B`;
  const units = ['KiB', 'MiB', 'GiB', 'TiB'];
  let value = bytes;
  let unit = 'B';
  for (const u of units) {
    if (value < 1024) break;
    value /= 1024;
    unit = u;
  }
  return `${value >= 100 ? value.toFixed(0) : value.toFixed(1)} ${unit}`;
}

function statusTag(result) {
  if (result.match === false) return '[MISMATCH]';
  if (result.detected.id === 'unknown') return '[unknown]';
  if (result.detected.id === 'empty') return '[empty]';
  if (result.match === true) return '[ok]';
  return '[--]';
}

function printHuman(results, errors) {
  for (const r of results) {
    const ext = r.extension ? `.${r.extension}` : '(no extension)';
    const matchText = r.match === true ? 'matches extension'
      : r.match === false ? 'DOES NOT match extension'
      : 'extension not checked';
    console.log(`${statusTag(r)} ${r.path}`);
    console.log(`  detected: ${r.detected.name} (${r.detected.mime}) · size: ${humanSize(r.size)} (${r.size} bytes) · extension: ${ext} · ${matchText}`);
    for (const note of r.notes) console.log(`  note: ${note}`);
    for (const warning of r.warnings) console.log(`  warning: ${warning}`);
  }
  for (const e of errors) console.error(`[error] ${e.path}: ${e.error}`);

  if (results.length > 1 || errors.length > 0) {
    const mismatches = results.filter((r) => r.match === false).length;
    const unknowns = results.filter((r) => r.detected.id === 'unknown' || r.detected.id === 'empty').length;
    console.log(`\n${results.length} file(s) checked, ${mismatches} mismatch(es), ${unknowns} unknown/empty, ${errors.length} error(s)`);
  }
}

function main(argv) {
  const options = { json: false, check: false, recursive: false };
  const inputs = [];
  let literal = false;

  for (const arg of argv) {
    if (literal) { inputs.push(arg); continue; }
    switch (arg) {
      case '--': literal = true; break;
      case '--json': options.json = true; break;
      case '--check': options.check = true; break;
      case '-r': case '--recursive': options.recursive = true; break;
      case '-h': case '--help': console.log(HELP); return 0;
      case '--version': console.log(VERSION); return 0;
      default:
        if (arg.startsWith('-') && arg !== '-') {
          console.error(`mime-peek: unknown option ${arg}\n\n${HELP}`);
          return 2;
        }
        inputs.push(arg);
    }
  }

  if (inputs.length === 0) {
    console.error(`mime-peek: no files given\n\n${HELP}`);
    return 2;
  }

  const { files, errors } = collectFiles(inputs, options.recursive);
  const results = [];
  for (const file of files) {
    try {
      results.push(inspect(file));
    } catch (err) {
      errors.push({ path: file, error: err.message });
    }
  }

  if (options.json) {
    console.log(JSON.stringify([...results, ...errors], null, 2));
  } else {
    printHuman(results, errors);
  }

  if (errors.length > 0) return 2;
  if (options.check && results.some(checkFails)) return 1;
  return 0;
}

if (require.main === module) {
  process.exitCode = main(process.argv.slice(2));
}

module.exports = { main, collectFiles, humanSize };
