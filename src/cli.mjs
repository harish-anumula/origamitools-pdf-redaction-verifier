#!/usr/bin/env node
// @origamitools/pdf-redaction-verifier CLI (MIT License)
// Independently reopens a PDF file and verifies 0 extractable text, metadata,
// annotations, incremental revisions, XMP streams, or forbidden stream strings.

import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const __filename = fileURLToPath(import.meta.url);
export const DEFAULT_MAX_FILE_BYTES = 100 * 1024 * 1024;

export function formatHelp() {
  return `@origamitools/pdf-redaction-verifier — Independent PDF redaction leak auditor

Usage:
  npx @origamitools/pdf-redaction-verifier <file.pdf> [options]

Options:
  --forbid <string>    Secret string to search across raw PDF bytes and every
                       decompressed PDF stream (UTF-8, Latin-1, UTF-16BE raw & hex,
                       and escaped PDF literal strings; repeatable)
  --max-bytes <n>      Maximum input PDF file size in bytes before rejecting
                       (default: ${DEFAULT_MAX_FILE_BYTES} / 100 MiB)
  --show-samples       Opt in to printing sample leaked text/metadata snippets
                       (disabled by default to avoid dumping secrets into CI logs)
  --json               Print machine-readable JSON verification report
  -h, --help           Show this help text and exit 0

Exit codes:
  0  Verified clean (ok === true, verdict === "verified-zero-text")
  1  Leaks detected, inconclusive parse, or CLI usage error

Examples:
  npx @origamitools/pdf-redaction-verifier redacted.pdf
  npx @origamitools/pdf-redaction-verifier redacted.pdf --forbid "123-45-6789" --json
`;
}

export function parseCliArgs(argv) {
  const opts = {
    filePath: null,
    forbiddenStrings: [],
    maxBytes: DEFAULT_MAX_FILE_BYTES,
    showSamples: false,
    json: false,
    help: false,
  };

  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i];
    if (arg === '--help' || arg === '-h') {
      opts.help = true;
    } else if (arg === '--json') {
      opts.json = true;
    } else if (arg === '--show-samples') {
      opts.showSamples = true;
    } else if (arg === '--forbid') {
      const val = argv[++i];
      if (!val || val.startsWith('--')) {
        throw new Error('--forbid requires a non-empty string');
      }
      opts.forbiddenStrings.push(val);
    } else if (arg === '--max-bytes') {
      const val = argv[++i];
      if (!val || !/^\d+$/.test(val)) {
        throw new Error('--max-bytes requires a positive integer');
      }
      const parsed = Number(val);
      if (!Number.isSafeInteger(parsed) || parsed <= 0) {
        throw new Error('--max-bytes requires a positive integer');
      }
      opts.maxBytes = parsed;
    } else if (arg.startsWith('-')) {
      throw new Error(`Unknown option: ${arg}`);
    } else if (!opts.filePath) {
      opts.filePath = path.resolve(arg);
    } else {
      throw new Error(`Unexpected extra positional argument: ${arg}`);
    }
  }

  if (!opts.help && !opts.filePath) {
    throw new Error('Missing PDF file path (use --help for usage)');
  }

  return opts;
}

async function withQuietStdoutConsole(fn) {
  const origLog = console.log;
  const origInfo = console.info;
  const origWarn = console.warn;
  const origDebug = console.debug;
  console.log = () => {};
  console.info = () => {};
  console.warn = () => {};
  console.debug = () => {};
  try {
    return await fn();
  } finally {
    console.log = origLog;
    console.info = origInfo;
    console.warn = origWarn;
    console.debug = origDebug;
  }
}

export async function runCli(argv = process.argv.slice(2)) {
  const opts = parseCliArgs(argv);

  if (opts.help) {
    process.stdout.write(formatHelp());
    return { exitCode: 0, help: true };
  }

  if (!fs.existsSync(opts.filePath)) {
    throw new Error(`File not found: ${opts.filePath}`);
  }

  const stat = fs.statSync(opts.filePath);
  if (!stat.isFile()) {
    throw new Error(`Not a regular file: ${opts.filePath}`);
  }
  if (stat.size > opts.maxBytes) {
    throw new Error(
      `File size (${stat.size} bytes) exceeds --max-bytes limit (${opts.maxBytes} bytes)`
    );
  }

  const { verifyRedactedPdfBytes } = await import('../dist/index.js');
  const bytes = new Uint8Array(fs.readFileSync(opts.filePath));
  const runVerify = () =>
    verifyRedactedPdfBytes(bytes, {
      forbiddenStrings: opts.forbiddenStrings,
      includeSamples: opts.showSamples,
    });
  const report = opts.json ? await withQuietStdoutConsole(runVerify) : await runVerify();

  const payload = {
    file: opts.filePath,
    ...report,
  };

  if (opts.json) {
    process.stdout.write(`${JSON.stringify(payload, null, 2)}\n`);
  } else if (report.ok) {
    process.stdout.write(
      `PASS [${report.verdict}]: ${opts.filePath} (${report.pageCount} page(s), 0 text items, 0 metadata/annot/outline/attachment/stream leaks, ${report.decompressedStreamsScanned} stream(s) decompressed)\n`
    );
  } else {
    process.stderr.write(
      `FAIL [${report.verdict}]: ${opts.filePath}\n${JSON.stringify(payload, null, 2)}\n`
    );
  }

  return { exitCode: report.ok ? 0 : 1, report: payload };
}

function isDirectCliInvocation() {
  if (!process.argv[1]) return false;
  try {
    return fs.realpathSync(process.argv[1]) === fs.realpathSync(__filename);
  } catch {
    return path.resolve(process.argv[1]) === __filename;
  }
}

if (isDirectCliInvocation()) {
  runCli(process.argv.slice(2))
    .then(({ exitCode }) => {
      process.exit(exitCode);
    })
    .catch((err) => {
      process.stderr.write(`Error: ${err instanceof Error ? err.message : String(err)}\n`);
      process.exit(1);
    });
}
