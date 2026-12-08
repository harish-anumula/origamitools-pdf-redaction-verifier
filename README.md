# `@origamitools/pdf-redaction-verifier`

Standalone, zero-upload MIT-licensed trust verifier extracted from [OrigamiTools.com](https://origamitools.com).

## Why this package exists

Drawing a black rectangle over text in macOS Preview, Word, or naive web tools does **not** remove the underlying PDF text objects — anyone can copy-paste or run `pdftotext` right through the black box. Worse, PDFs frequently leak redacted content through hidden annotations, structure-tree `Alt`/`ActualText`, form fields, XFA payloads, document `Info` / custom metadata, compressed XMP XML streams, bookmarks, `/AF` associated files and embedded attachments, optional content groups (layers), or incremental save histories.

`@origamitools/pdf-redaction-verifier` independently reopens final PDF bytes and checks every one of those surfaces fail-closed:

1. **Bounded raw & decompressed stream inspection (before PDF.js)** — parses stream dictionaries and inflates FlateDecode / ASCIIHexDecode / ASCII85Decode streams under strict decompression budgets before invoking PDF.js, catching compressed XMP/XML metadata and caller-supplied `forbiddenStrings` across UTF-8, Latin-1, raw UTF-16BE, and hex-escaped UTF-16BE bytes. Exceeding decompression limits or encountering uninspectable/unsupported streams fails closed immediately before PDF.js runs.
2. **Fail-closed PDF.js extraction** — loads the document with `stopAtErrors: true` and `verbosity: 0`, inspects every page's `getTextContent()`, `getStructTree()`, `getAnnotations({ intent: 'any' })` (counting **every** surviving annotation, text or non-text, plus `textContent` and file attachments), `getJSActions()`, document `Info`/custom/XMP metadata, `getFieldObjects()`, `getPageLabels()`, `getOptionalContentConfig()`, `getOutline()`, and `getAttachments()`. Any rejected PDF.js check is recorded in `failedChecks` and prevents a clean verdict.
3. **Structural attachment & `/AF` detection** — scans PDF object tokens (including hex-escaped names and `/ObjStm` streams) for `/AF`, `/EmbeddedFiles`, `/Filespec`, and `/EF` markers independently of PDF.js's name-tree attachment lookup.
4. **Real incremental revision detection** — inspects the terminal `startxref` and follows trailer / XRef-stream `/Prev` chains instead of naively counting `%%EOF` bytes inside arbitrary streams.
5. **Safe CI logging by default** — reports counts, page numbers, and finding types without printing leaked secret text unless `includeSamples: true` (or CLI `--show-samples`) is explicitly enabled.

## Installation

```bash
npm install @origamitools/pdf-redaction-verifier
```

Ships compiled ESM (`dist/index.js`) and TypeScript declarations (`dist/index.d.ts`) for Node `>= 22.0.0`.

## Programmatic API

```ts
import fs from 'node:fs';
import { verifyRedactedPdfBytes } from '@origamitools/pdf-redaction-verifier';

const pdfBytes = new Uint8Array(fs.readFileSync('redacted.pdf'));
const report = await verifyRedactedPdfBytes(pdfBytes, {
  forbiddenStrings: ['123-45-6789', 'Résumé', 'Confidential Client'],
  // includeSamples: true, // opt-in for local debugging only (default false)
});

if (!report.ok) {
  console.error('Redaction verification failed:', report);
  process.exit(1);
}
// report.ok === true ONLY when:
// - pageCount > 0
// - extractedTextItemCount === 0
// - annotationLeakCount === 0
// - metadataLeakCount === 0
// - outlineLeakCount === 0
// - attachmentLeakCount === 0
// - rawStreamLeakCount === 0
// - skippedStreams === 0 && budgetExceeded === false
// - failedChecks.length === 0
// - incrementalEofCount === 1
// - hasXmpMetadataStream === false
```

## CLI Usage

```bash
npx @origamitools/pdf-redaction-verifier --help

# Verify a redacted PDF (exits 0 only on verified-zero-text)
npx @origamitools/pdf-redaction-verifier ./redacted.pdf

# Scan raw & decompressed streams for forbidden strings (including non-ASCII), emitting pure JSON
npx @origamitools/pdf-redaction-verifier ./redacted.pdf \
  --forbid "123-45-6789" \
  --forbid "Résumé" \
  --json
```

### CLI Flags

| Flag | Description |
|---|---|
| `<file.pdf>` | Path to the PDF file to verify |
| `--forbid <string>` | Secret string to check across raw bytes and decompressed streams in UTF-8, Latin-1, raw UTF-16BE, and hex-escaped UTF-16BE (repeatable) |
| `--show-samples` | Opt in to printing sample leaked snippets (disabled by default to keep CI logs free of secrets) |
| `--json` | Emit clean machine-readable JSON verification report on stdout |
| `-h, --help` | Print help text and exit `0` |

## Build, Typecheck & Testing

```bash
npm run build
npm run typecheck
npm test
```

## License

MIT — Copyright (c) 2026 Harish Anumula.
