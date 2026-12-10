# `@origamitools/pdf-redaction-verifier`

**Try it live in your browser (zero upload, includes a sample leaked PDF):** [https://origamitools.com/pdf-true-redact-xray/](https://origamitools.com/pdf-true-redact-xray/)

Standalone, zero-upload MIT-licensed trust verifier extracted from [OrigamiTools.com](https://origamitools.com).

## Why this package exists

Drawing a black rectangle over text in macOS Preview, Word, or naive web tools does **not** remove the underlying PDF text objects — anyone can copy-paste or run `pdftotext` right through the black box. Worse, PDFs frequently leak redacted content through hidden annotations, structure-tree `Alt`/`ActualText`, form fields, XFA payloads, document `Info` / custom metadata, compressed XMP XML streams, bookmarks, `/AF` associated files and embedded attachments, optional content groups (layers), or incremental save histories.

`@origamitools/pdf-redaction-verifier` independently reopens final PDF bytes and checks every one of those surfaces fail-closed:

1. **Bounded raw & decompressed stream inspection (before PDF.js)** — parses stream dictionaries (requiring unambiguous direct `/Length` boundaries), inflates FlateDecode / ASCIIHexDecode / ASCII85Decode streams under strict decompression budgets before invoking PDF.js, scans **all** raw and decompressed streams (including unreferenced/orphan stream objects) for PDF text-drawing operators (`Tj`, `TJ`, `'`, `"`), catches compressed XMP/XML metadata, and hunts caller-supplied `forbiddenStrings` across UTF-8, Latin-1/PDFDocEncoding, raw UTF-16BE, hex strings (UTF-8, Latin-1, and UTF-16BE), and unescaped PDF literal strings (`\ddd` octal, standard escapes, and line continuations). Exceeding decompression limits or encountering uninspectable/unsupported/ambiguous streams fails closed immediately before PDF.js runs.
2. **Fail-closed PDF.js extraction** — loads the document with `stopAtErrors: true` and `verbosity: 0`, inspects every page's `getTextContent()`, `getStructTree()` (with recursion depth guards), `getAnnotations({ intent: 'any' })` (counting **every** surviving annotation, text or non-text, plus `textContent` and file attachments), `getJSActions()`, document `Info`/custom/XMP metadata, `getFieldObjects()`, `getPageLabels()`, `getOptionalContentConfig()`, `getOutline()` (including untitled bookmark entries and recursion depth guards), and `getAttachments()`. Any rejected PDF.js check is recorded in `failedChecks` and prevents a clean verdict.
3. **Structural leak & encryption detection** — scans PDF object tokens (including hex-escaped names and `/ObjStm` streams) for `/AF`, `/EmbeddedFiles`, `/EmbeddedFile`, `/Filespec`, `/EF`, non-empty `/Annots`, page `/Thumb` thumbnails, `/OpenAction`, `/AA`, `/URI` actions, `/Threads`, `/PieceInfo`, `/Encrypt` dictionaries (ciphertext streams cannot be verified clean), `StructElem` `/E` (expansion text) and `/T` (title), and non-empty `/Outlines` trees independently of PDF.js.
4. **Real incremental revision detection** — inspects the terminal `startxref` and follows trailer / XRef-stream `/Prev` chains instead of naively counting `%%EOF` bytes inside arbitrary streams.
5. **Safe CI logging by default** — reports counts, page numbers, and finding types without printing leaked secret text unless `includeSamples: true` (or CLI `--show-samples`) is explicitly enabled.

### Scope & Limitations

- **What this verifies:** PDF text-drawing operators (active and orphan/unreferenced streams), document/XMP/custom metadata, annotations and form fields, outlines/bookmarks, thumbnails (`/Thumb`), actions (`/OpenAction`, `/AA`, `/URI`, JS), threads, `/PieceInfo`, attachments, structure-tree text (`Alt`, `ActualText`, `/E`, `/T`), incremental revisions, encryption (`/Encrypt`), and raw/decompressed streams.
- **What this does NOT verify:** It does **not** run OCR on rasterized pixel images — if sensitive text remains visually legible inside a rasterized image, visual/OCR review is still required.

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
| `--forbid <string>` | Secret string to check across raw bytes and decompressed streams in UTF-8, Latin-1, raw UTF-16BE, hex strings (UTF-8, Latin-1, UTF-16BE), and escaped PDF literal strings (repeatable) |
| `--max-bytes <n>` | Maximum input PDF file size in bytes before rejecting (default `104857600` / 100 MiB) |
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
