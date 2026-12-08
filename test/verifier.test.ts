import { describe, it, expect } from 'vitest';
import { deflateSync, createDeflate, constants as zlibConstants } from 'node:zlib';
import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { verifyRedactedPdfBytes } from '../src/index.ts';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const PKG_ROOT = path.resolve(__dirname, '..');

/**
 * Minimal deterministic raw PDF builder (zero external deps) for test fixtures.
 */
function buildPdf(
  objects: Array<string | Uint8Array>,
  extraTrailerEntries = '',
  infoObjNum?: number
): Uint8Array {
  const chunks: Uint8Array[] = [];
  const enc = new TextEncoder();
  const pushStr = (s: string) => chunks.push(enc.encode(s));
  const offsets: number[] = [0];

  const byteLen = () => chunks.reduce((acc, c) => acc + c.byteLength, 0);

  pushStr('%PDF-1.4\n');
  for (let i = 0; i < objects.length; i++) {
    offsets.push(byteLen());
    pushStr(`${i + 1} 0 obj\n`);
    const obj = objects[i];
    if (typeof obj === 'string') {
      pushStr(obj);
    } else {
      chunks.push(obj);
    }
    pushStr('\nendobj\n');
  }

  const xrefOffset = byteLen();
  pushStr(`xref\n0 ${objects.length + 1}\n0000000000 65535 f \n`);
  for (let i = 1; i <= objects.length; i++) {
    pushStr(`${String(offsets[i]).padStart(10, '0')} 00000 n \n`);
  }
  const infoPart = infoObjNum ? ` /Info ${infoObjNum} 0 R` : '';
  pushStr(
    `trailer\n<< /Size ${objects.length + 1} /Root 1 0 R${infoPart}${extraTrailerEntries} >>\nstartxref\n${xrefOffset}\n%%EOF\n`
  );

  const total = byteLen();
  const out = new Uint8Array(total);
  let pos = 0;
  for (const c of chunks) {
    out.set(c, pos);
    pos += c.byteLength;
  }
  return out;
}

function makeStreamObj(dictExtras: string, rawPayload: Uint8Array): Uint8Array {
  const enc = new TextEncoder();
  const head = enc.encode(`<< /Length ${rawPayload.byteLength}${dictExtras} >>\nstream\n`);
  const tail = enc.encode('\nendstream');
  const out = new Uint8Array(head.byteLength + rawPayload.byteLength + tail.byteLength);
  out.set(head, 0);
  out.set(rawPayload, head.byteLength);
  out.set(tail, head.byteLength + rawPayload.byteLength);
  return out;
}

function makeCleanBlankPdf(): Uint8Array {
  const emptyStream = makeStreamObj('', new TextEncoder().encode('q Q'));
  return buildPdf([
    '<< /Type /Catalog /Pages 2 0 R >>',
    '<< /Type /Pages /Kids [3 0 R] /Count 1 >>',
    '<< /Type /Page /Parent 2 0 R /MediaBox [0 0 300 300] /Contents 4 0 R >>',
    emptyStream,
  ]);
}

function makeFakeBlackBoxOverlayPdf(secretText: string): Uint8Array {
  // Draws text first, then paints an opaque black rectangle directly over it
  const content = `BT /F1 12 Tf 40 200 Td (${secretText}) Tj ET\n0 0 0 rg 35 190 220 25 re f`;
  const compressed = new Uint8Array(deflateSync(Buffer.from(content, 'utf8')));
  return buildPdf([
    '<< /Type /Catalog /Pages 2 0 R >>',
    '<< /Type /Pages /Kids [3 0 R] /Count 1 >>',
    '<< /Type /Page /Parent 2 0 R /MediaBox [0 0 300 300] /Resources << /Font << /F1 5 0 R >> >> /Contents 4 0 R >>',
    makeStreamObj(' /Filter /FlateDecode', compressed),
    '<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>',
  ]);
}

function makeRealIncrementalSavePdf(): Uint8Array {
  const enc = new TextEncoder();
  const rev1 = makeCleanBlankPdf();
  const rev1Ascii = new TextDecoder('latin1').decode(rev1);
  const startxrefMatch = rev1Ascii.match(/startxref\s+(\d+)/);
  if (!startxrefMatch) throw new Error('Expected startxref in base PDF');
  const prevXrefOffset = Number(startxrefMatch[1]);

  const obj4Offset = rev1.byteLength;
  const updatedStream = '4 0 obj\n<< /Length 3 >>\nstream\nq Q\nendstream\nendobj\n';
  const xref2Offset = obj4Offset + Buffer.byteLength(updatedStream, 'latin1');
  const rev2 =
    updatedStream +
    `xref\n4 1\n${String(obj4Offset).padStart(10, '0')} 00000 n \n` +
    `trailer\n<< /Size 5 /Root 1 0 R /Prev ${prevXrefOffset} >>\nstartxref\n${xref2Offset}\n%%EOF\n`;

  const rev2Bytes = enc.encode(rev2);
  const combined = new Uint8Array(rev1.byteLength + rev2Bytes.byteLength);
  combined.set(rev1, 0);
  combined.set(rev2Bytes, rev1.byteLength);
  return combined;
}

describe('@origamitools/pdf-redaction-verifier', () => {
  it('verifies a clean zero-text single-revision PDF as verified-zero-text', async () => {
    const cleanBytes = makeCleanBlankPdf();
    const report = await verifyRedactedPdfBytes(cleanBytes);

    expect(report.ok).toBe(true);
    expect(report.verdict).toBe('verified-zero-text');
    expect(report.pageCount).toBe(1);
    expect(report.extractedTextItemCount).toBe(0);
    expect(report.metadataLeakCount).toBe(0);
    expect(report.annotationLeakCount).toBe(0);
    expect(report.rawStreamLeakCount).toBe(0);
    expect(report.incrementalEofCount).toBe(1);
    expect(report.hasXmpMetadataStream).toBe(false);
    expect(report.budgetExceeded).toBe(false);
    expect(report.failedChecks).toEqual([]);
    expect(report.sampleLeakedSnippets).toEqual([]);
  });

  it('catches fake black-box overlays and redacts secret snippets unless includeSamples is enabled', async () => {
    const fakeRedacted = makeFakeBlackBoxOverlayPdf('SSN_123_45_6789_LEAK');

    // Default mode: counts + safe findings only, NO secret text dumped in sampleLeakedSnippets
    const defaultReport = await verifyRedactedPdfBytes(fakeRedacted, {
      forbiddenStrings: ['SSN_123_45_6789_LEAK'],
    });
    expect(defaultReport.ok).toBe(false);
    expect(defaultReport.verdict).toBe('leaks-detected');
    expect(defaultReport.extractedTextItemCount).toBeGreaterThan(0);
    expect(defaultReport.rawStreamLeakCount).toBeGreaterThan(0);
    expect(defaultReport.decompressedStreamsScanned).toBeGreaterThanOrEqual(1);
    expect(defaultReport.sampleLeakedSnippets).toEqual([]);
    expect(JSON.stringify(defaultReport)).not.toContain('SSN_123_45_6789_LEAK');
    expect(defaultReport.findings.some((f) => f.type === 'extracted-text' && f.page === 1)).toBe(true);
    expect(defaultReport.findings.some((f) => f.type === 'forbidden-string-match')).toBe(true);

    // Opt-in includeSamples: true emits diagnostic snippets
    const verboseReport = await verifyRedactedPdfBytes(fakeRedacted, {
      forbiddenStrings: ['SSN_123_45_6789_LEAK'],
      includeSamples: true,
    });
    expect(verboseReport.sampleLeakedSnippets.some((s) => s.includes('SSN_123_45_6789_LEAK'))).toBe(
      true
    );
  });

  it('catches compressed FlateDecode XMP metadata streams and Document Info metadata', async () => {
    const xmpXml =
      '<?xpacket begin="" id="W5M0MpCehiHzreSzNTczkc9d"?><x:xmpmeta xmlns:x="adobe:ns:meta/"><rdf:RDF></rdf:RDF></x:xmpmeta>';
    const compressedXmp = new Uint8Array(deflateSync(Buffer.from(xmpXml, 'utf8')));
    const bytes = buildPdf(
      [
        '<< /Type /Catalog /Pages 2 0 R >>',
        '<< /Type /Pages /Kids [3 0 R] /Count 1 >>',
        '<< /Type /Page /Parent 2 0 R /MediaBox [0 0 300 300] /Contents 4 0 R >>',
        makeStreamObj(' /Filter /FlateDecode', compressedXmp),
        '<< /Author (Jane Secret) /Title (Private Filing) >>',
      ],
      '',
      5
    );

    const report = await verifyRedactedPdfBytes(bytes);
    expect(report.ok).toBe(false);
    expect(report.verdict).toBe('leaks-detected');
    expect(report.hasXmpMetadataStream).toBe(true);
    expect(report.metadataLeakCount).toBeGreaterThanOrEqual(2);
    expect(report.decompressedStreamsScanned).toBeGreaterThanOrEqual(1);
  });

  it('catches forbidden strings hidden inside a FlateDecode PDF comment stream', async () => {
    const hiddenPayload = new Uint8Array(
      deflateSync(Buffer.from('% HIDDEN_COMMENT_SECRET_999\nq Q\n', 'utf8'))
    );
    const bytes = buildPdf([
      '<< /Type /Catalog /Pages 2 0 R >>',
      '<< /Type /Pages /Kids [3 0 R] /Count 1 >>',
      '<< /Type /Page /Parent 2 0 R /MediaBox [0 0 300 300] /Contents 4 0 R >>',
      makeStreamObj(' /Filter /FlateDecode', hiddenPayload),
    ]);

    const report = await verifyRedactedPdfBytes(bytes, {
      forbiddenStrings: ['HIDDEN_COMMENT_SECRET_999'],
    });
    expect(report.ok).toBe(false);
    expect(report.verdict).toBe('leaks-detected');
    expect(report.rawStreamLeakCount).toBe(1);
    expect(report.decompressedStreamsScanned).toBe(1);
  });

  it('detects real incremental saves via startxref /Prev links while allowing literal %%EOF inside single-revision streams', async () => {
    // 1. Real incremental save (revision 1 + appended revision 2 with /Prev link) MUST fail
    const incPdf = makeRealIncrementalSavePdf();
    const incReport = await verifyRedactedPdfBytes(incPdf);
    expect(incReport.ok).toBe(false);
    expect(incReport.incrementalEofCount).toBe(2);
    expect(incReport.verdict).toBe('leaks-detected');
    expect(incReport.findings.some((f) => f.type === 'incremental-revision')).toBe(true);

    // 2. Single-revision PDF containing literal %%EOF inside a comment stream MUST verify clean
    const eofInStreamPayload = new TextEncoder().encode('% literal %%EOF inside stream\nq Q\n');
    const singleRevWithLiteralEof = buildPdf([
      '<< /Type /Catalog /Pages 2 0 R >>',
      '<< /Type /Pages /Kids [3 0 R] /Count 1 >>',
      '<< /Type /Page /Parent 2 0 R /MediaBox [0 0 300 300] /Contents 4 0 R >>',
      makeStreamObj('', eofInStreamPayload),
    ]);
    const singleRevReport = await verifyRedactedPdfBytes(singleRevWithLiteralEof);
    expect(singleRevReport.ok).toBe(true);
    expect(singleRevReport.incrementalEofCount).toBe(1);
    expect(singleRevReport.verdict).toBe('verified-zero-text');

    // 3. Corrupt non-PDF bytes return inconclusive with failedChecks populated
    const corruptReport = await verifyRedactedPdfBytes(new TextEncoder().encode('not-a-pdf'));
    expect(corruptReport.ok).toBe(false);
    expect(corruptReport.verdict).toBe('inconclusive');
    expect(corruptReport.failedChecks.length).toBeGreaterThan(0);
  });

  it('flags surviving non-text annotations and PDF 2.0 /AF associated-file references', async () => {
    // 1. Visual Square annotation with zero text fields MUST still count as annotationLeakCount >= 1
    const nonTextAnnotPdf = buildPdf([
      '<< /Type /Catalog /Pages 2 0 R >>',
      '<< /Type /Pages /Kids [3 0 R] /Count 1 >>',
      '<< /Type /Page /Parent 2 0 R /MediaBox [0 0 300 300] /Contents 4 0 R /Annots [5 0 R] >>',
      makeStreamObj('', new TextEncoder().encode('q Q')),
      '<< /Type /Annot /Subtype /Square /Rect [10 10 80 80] /C [1 0 0] >>',
    ]);
    const annotReport = await verifyRedactedPdfBytes(nonTextAnnotPdf);
    expect(annotReport.ok).toBe(false);
    expect(annotReport.verdict).toBe('leaks-detected');
    expect(annotReport.annotationLeakCount).toBe(1);
    expect(annotReport.findings.some((f) => f.type === 'annotation' && f.page === 1)).toBe(true);

    // 2. PDF 2.0 /AF associated-file reference on Catalog (not in /Names /EmbeddedFiles) MUST fail
    const afPayload = new TextEncoder().encode('secret attached csv');
    const afPdf = buildPdf([
      '<< /Type /Catalog /Pages 2 0 R /AF [5 0 R] >>',
      '<< /Type /Pages /Kids [3 0 R] /Count 1 >>',
      '<< /Type /Page /Parent 2 0 R /MediaBox [0 0 300 300] /Contents 4 0 R >>',
      makeStreamObj('', new TextEncoder().encode('q Q')),
      '<< /Type /Filespec /F (hidden.csv) /AFRelationship /Source /EF << /F 6 0 R >> >>',
      makeStreamObj(' /Type /EmbeddedFile', afPayload),
    ]);
    const afReport = await verifyRedactedPdfBytes(afPdf);
    expect(afReport.ok).toBe(false);
    expect(afReport.verdict).toBe('leaks-detected');
    expect(afReport.attachmentLeakCount).toBeGreaterThan(0);
    expect(afReport.findings.some((f) => f.type === 'structural-attachment' && f.detail === '/AF')).toBe(
      true
    );

    // 3. Hex-escaped /A#46 associated-file name MUST also be caught
    const hexAfPdf = buildPdf([
      '<< /Type /Catalog /Pages 2 0 R /A#46 [5 0 R] >>',
      '<< /Type /Pages /Kids [3 0 R] /Count 1 >>',
      '<< /Type /Page /Parent 2 0 R /MediaBox [0 0 300 300] /Contents 4 0 R >>',
      makeStreamObj('', new TextEncoder().encode('q Q')),
      '<< /Type /File#73pec /F (hidden2.csv) >>',
    ]);
    const hexAfReport = await verifyRedactedPdfBytes(hexAfPdf);
    expect(hexAfReport.ok).toBe(false);
    expect(hexAfReport.verdict).toBe('leaks-detected');
    expect(hexAfReport.attachmentLeakCount).toBeGreaterThanOrEqual(2);

    // 4. Orphaned /Type /EmbeddedFile stream (no /AF, /Filespec, or /EmbeddedFiles) MUST fail
    const orphanedEmbeddedFilePdf = buildPdf([
      '<< /Type /Catalog /Pages 2 0 R >>',
      '<< /Type /Pages /Kids [3 0 R] /Count 1 >>',
      '<< /Type /Page /Parent 2 0 R /MediaBox [0 0 300 300] /Contents 4 0 R >>',
      makeStreamObj('', new TextEncoder().encode('q Q')),
      makeStreamObj(' /Type /EmbeddedFile', new TextEncoder().encode('orphaned attachment bytes')),
    ]);
    const orphanReport = await verifyRedactedPdfBytes(orphanedEmbeddedFilePdf);
    expect(orphanReport.ok).toBe(false);
    expect(orphanReport.verdict).toBe('leaks-detected');
    expect(orphanReport.attachmentLeakCount).toBeGreaterThanOrEqual(1);
    expect(
      orphanReport.findings.some(
        (f) => f.type === 'structural-attachment' && f.detail === '/EmbeddedFile'
      )
    ).toBe(true);

    // 5. Malformed/dangling /Annots [99 0 R] dropped silently by PDF.js MUST still fail via independent /Annots scan
    const danglingAnnotsPdf = buildPdf([
      '<< /Type /Catalog /Pages 2 0 R >>',
      '<< /Type /Pages /Kids [3 0 R] /Count 1 >>',
      '<< /Type /Page /Parent 2 0 R /MediaBox [0 0 300 300] /Contents 4 0 R /Annots [99 0 R] >>',
      makeStreamObj('', new TextEncoder().encode('q Q')),
    ]);
    const danglingReport = await verifyRedactedPdfBytes(danglingAnnotsPdf);
    expect(danglingReport.ok).toBe(false);
    expect(danglingReport.verdict).toBe('leaks-detected');
    expect(danglingReport.annotationLeakCount).toBeGreaterThanOrEqual(1);
    expect(danglingReport.findings.some((f) => f.type === 'structural-annots')).toBe(true);

    // Empty /Annots [] array is benign and still verifies clean
    const emptyAnnotsPdf = buildPdf([
      '<< /Type /Catalog /Pages 2 0 R >>',
      '<< /Type /Pages /Kids [3 0 R] /Count 1 >>',
      '<< /Type /Page /Parent 2 0 R /MediaBox [0 0 300 300] /Contents 4 0 R /Annots [] >>',
      makeStreamObj('', new TextEncoder().encode('q Q')),
    ]);
    const emptyAnnotsReport = await verifyRedactedPdfBytes(emptyAnnotsPdf);
    expect(emptyAnnotsReport.ok).toBe(true);
    expect(emptyAnnotsReport.verdict).toBe('verified-zero-text');

    // 6. Document-defined JS action name must NOT leak into findings[].detail unless includeSamples is true
    const namedJsPdf = buildPdf([
      '<< /Type /Catalog /Pages 2 0 R /Names << /JavaScript << /Names [(SECRET_JS_NAME_LEAK) 5 0 R] >> >> >>',
      '<< /Type /Pages /Kids [3 0 R] /Count 1 >>',
      '<< /Type /Page /Parent 2 0 R /MediaBox [0 0 300 300] /Contents 4 0 R >>',
      makeStreamObj('', new TextEncoder().encode('q Q')),
      '<< /S /JavaScript /JS (app.alert("hi");) >>',
    ]);
    const jsDefaultReport = await verifyRedactedPdfBytes(namedJsPdf);
    expect(jsDefaultReport.ok).toBe(false);
    expect(jsDefaultReport.verdict).toBe('leaks-detected');
    expect(jsDefaultReport.annotationLeakCount).toBeGreaterThanOrEqual(1);
    expect(JSON.stringify(jsDefaultReport)).not.toContain('SECRET_JS_NAME_LEAK');

    const jsVerboseReport = await verifyRedactedPdfBytes(namedJsPdf, { includeSamples: true });
    expect(
      jsVerboseReport.sampleLeakedSnippets.some((s) => s.includes('SECRET_JS_NAME_LEAK'))
    ).toBe(true);
  });

  it('catches non-ASCII forbidden strings in UTF-8, Latin-1, raw UTF-16BE, and hex-escaped UTF-16BE', async () => {
    // 1. UTF-8 inside FlateDecode stream ("Résumé" and "東京")
    const utf8Compressed = new Uint8Array(
      deflateSync(Buffer.from('% Résumé 東京\nq Q\n', 'utf8'))
    );
    const utf8Pdf = buildPdf([
      '<< /Type /Catalog /Pages 2 0 R >>',
      '<< /Type /Pages /Kids [3 0 R] /Count 1 >>',
      '<< /Type /Page /Parent 2 0 R /MediaBox [0 0 300 300] /Contents 4 0 R >>',
      makeStreamObj(' /Filter /FlateDecode', utf8Compressed),
    ]);
    const utf8Report = await verifyRedactedPdfBytes(utf8Pdf, {
      forbiddenStrings: ['Résumé', '東京'],
    });
    expect(utf8Report.ok).toBe(false);
    expect(utf8Report.verdict).toBe('leaks-detected');
    expect(utf8Report.rawStreamLeakCount).toBe(2);

    // 2. Latin-1 single-byte encoded "Résumé" (0xE9 for é) inside FlateDecode stream
    const latin1Payload = Uint8Array.from(Buffer.from('% R\xe9sum\xe9\nq Q\n', 'latin1'));
    const latin1Compressed = new Uint8Array(deflateSync(Buffer.from(latin1Payload)));
    const latin1Pdf = buildPdf([
      '<< /Type /Catalog /Pages 2 0 R >>',
      '<< /Type /Pages /Kids [3 0 R] /Count 1 >>',
      '<< /Type /Page /Parent 2 0 R /MediaBox [0 0 300 300] /Contents 4 0 R >>',
      makeStreamObj(' /Filter /FlateDecode', latin1Compressed),
    ]);
    const latin1Report = await verifyRedactedPdfBytes(latin1Pdf, {
      forbiddenStrings: ['Résumé'],
    });
    expect(latin1Report.ok).toBe(false);
    expect(latin1Report.rawStreamLeakCount).toBe(1);

    // 3. Raw UTF-16BE bytes (with FE FF BOM) for "東京" inside a FlateDecode stream
    const tokyoUtf16Be = Uint8Array.from([
      0x25, 0x20, 0xfe, 0xff, 0x67, 0x71, 0x4e, 0xac, 0x0a, 0x71, 0x20, 0x51, 0x0a,
    ]);
    const utf16RawCompressed = new Uint8Array(deflateSync(Buffer.from(tokyoUtf16Be)));
    const utf16RawPdf = buildPdf([
      '<< /Type /Catalog /Pages 2 0 R >>',
      '<< /Type /Pages /Kids [3 0 R] /Count 1 >>',
      '<< /Type /Page /Parent 2 0 R /MediaBox [0 0 300 300] /Contents 4 0 R >>',
      makeStreamObj(' /Filter /FlateDecode', utf16RawCompressed),
    ]);
    const utf16RawReport = await verifyRedactedPdfBytes(utf16RawPdf, {
      forbiddenStrings: ['東京'],
    });
    expect(utf16RawReport.ok).toBe(false);
    expect(utf16RawReport.rawStreamLeakCount).toBe(1);

    // 4. Hex-escaped UTF-16BE (<FEFF005200E900730075006D00E9> and <FEFF 6771 4EAC>) in raw PDF
    const hexUtf16Pdf = buildPdf([
      '<< /Type /Catalog /Pages 2 0 R >>',
      '<< /Type /Pages /Kids [3 0 R] /Count 1 >>',
      '<< /Type /Page /Parent 2 0 R /MediaBox [0 0 300 300] /Contents 4 0 R >>',
      makeStreamObj(
        '',
        new TextEncoder().encode('% <FEFF005200E900730075006D00E9> <FEFF 6771 4EAC>\nq Q\n')
      ),
    ]);
    const hexUtf16Report = await verifyRedactedPdfBytes(hexUtf16Pdf, {
      forbiddenStrings: ['Résumé', '東京'],
    });
    expect(hexUtf16Report.ok).toBe(false);
    expect(hexUtf16Report.rawStreamLeakCount).toBe(2);
  });

  it('enforces decompression budget before invoking PDF.js and returns inconclusive on bombs', async () => {
    // 2 MiB of zeros compresses to ~2 KiB -> exceeds 4 KiB maxStreamDecompressBytes cap
    const bombDecompressed = Buffer.alloc(2 * 1024 * 1024, 0x20);
    const bombCompressed = new Uint8Array(deflateSync(bombDecompressed));
    const bombPdf = buildPdf([
      '<< /Type /Catalog /Pages 2 0 R >>',
      '<< /Type /Pages /Kids [3 0 R] /Count 1 >>',
      '<< /Type /Page /Parent 2 0 R /MediaBox [0 0 300 300] /Contents 4 0 R >>',
      makeStreamObj(' /Filter /FlateDecode', bombCompressed),
    ]);

    const bombReport = await verifyRedactedPdfBytes(bombPdf, {
      maxStreamDecompressBytes: 4096,
    });
    expect(bombReport.ok).toBe(false);
    expect(bombReport.verdict).toBe('inconclusive');
    expect(bombReport.budgetExceeded).toBe(true);
    expect(bombReport.skippedStreams).toBeGreaterThanOrEqual(1);
    // pageCount === 0 confirms PDF.js was never invoked on the bomb
    expect(bombReport.pageCount).toBe(0);
    expect(bombReport.failedChecks).toContain('decompression-budget-exceeded');
  });

  it('fails closed on PDF.js inspection errors with stopAtErrors and records failedChecks', async () => {
    // Valid xref & Catalog, but /Pages points to a corrupt /Kids entry so PDF.js fails page inspection
    const brokenPagesPdf = buildPdf([
      '<< /Type /Catalog /Pages 2 0 R >>',
      '<< /Type /Pages /Kids [99 0 R] /Count 1 >>',
    ]);
    const report = await verifyRedactedPdfBytes(brokenPagesPdf);
    expect(report.ok).toBe(false);
    expect(report.verdict).toBe('inconclusive');
    expect(report.failedChecks.length).toBeGreaterThan(0);
  });

  it('CLI --help, clean PDF exit 0, leaked PDF exit 1, --show-samples, and clean JSON stdout on corrupt inputs', () => {
    const cliPath = path.join(PKG_ROOT, 'src', 'cli.mjs');
    const helpOut = execFileSync(process.execPath, [cliPath, '--help'], { encoding: 'utf8' });
    expect(helpOut).toContain('@origamitools/pdf-redaction-verifier');
    expect(helpOut).toContain('--forbid');
    expect(helpOut).toContain('--show-samples');
    expect(helpOut).toContain('--json');

    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'pdf-redact-cli-'));
    try {
      const cleanFile = path.join(tmpDir, 'clean.pdf');
      const leakedFile = path.join(tmpDir, 'leaked.pdf');
      const corruptFile = path.join(tmpDir, 'corrupt.pdf');
      fs.writeFileSync(cleanFile, makeCleanBlankPdf());
      fs.writeFileSync(leakedFile, makeFakeBlackBoxOverlayPdf('CLI_SECRET_42'));
      fs.writeFileSync(corruptFile, 'not-a-real-pdf-payload');

      const cleanJson = JSON.parse(
        execFileSync(process.execPath, [cliPath, cleanFile, '--json'], { encoding: 'utf8' })
      );
      expect(cleanJson.ok).toBe(true);
      expect(cleanJson.verdict).toBe('verified-zero-text');

      let failedExitCode = 0;
      let leakedStdout = '';
      try {
        execFileSync(process.execPath, [cliPath, leakedFile, '--forbid', 'CLI_SECRET_42', '--json'], {
          encoding: 'utf8',
          stdio: ['ignore', 'pipe', 'pipe'],
        });
      } catch (err: unknown) {
        const e = err as { status?: number; stdout?: string };
        failedExitCode = e.status ?? -1;
        leakedStdout = String(e.stdout || '');
      }
      expect(failedExitCode).toBe(1);
      const leakedJson = JSON.parse(leakedStdout);
      expect(leakedJson.ok).toBe(false);
      expect(leakedJson.verdict).toBe('leaks-detected');
      expect(leakedJson.extractedTextItemCount).toBeGreaterThan(0);
      expect(leakedJson.rawStreamLeakCount).toBeGreaterThan(0);
      // Secret text must NOT be dumped by default
      expect(leakedJson.sampleLeakedSnippets).toEqual([]);
      expect(leakedStdout).not.toContain('CLI_SECRET_42');

      // Opt-in --show-samples includes leaked snippets
      let samplesStdout = '';
      try {
        execFileSync(
          process.execPath,
          [cliPath, leakedFile, '--forbid', 'CLI_SECRET_42', '--show-samples', '--json'],
          { encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'] }
        );
      } catch (err: unknown) {
        const e = err as { stdout?: string };
        samplesStdout = String(e.stdout || '');
      }
      const samplesJson = JSON.parse(samplesStdout);
      expect(samplesJson.sampleLeakedSnippets.some((s: string) => s.includes('CLI_SECRET_42'))).toBe(
        true
      );

      // Corrupt non-PDF input still produces pure parseable JSON on stdout
      let corruptExit = 0;
      let corruptStdout = '';
      try {
        execFileSync(process.execPath, [cliPath, corruptFile, '--json'], {
          encoding: 'utf8',
          stdio: ['ignore', 'pipe', 'pipe'],
        });
      } catch (err: unknown) {
        const e = err as { status?: number; stdout?: string };
        corruptExit = e.status ?? -1;
        corruptStdout = String(e.stdout || '');
      }
      expect(corruptExit).toBe(1);
      const corruptJson = JSON.parse(corruptStdout);
      expect(corruptJson.ok).toBe(false);
      expect(corruptJson.verdict).toBe('inconclusive');
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it('decodes chained [/ASCIIHexDecode /FlateDecode] & [/ASCII85Decode /FlateDecode] streams and fails closed on unsupported streams', async () => {
    const encodeAscii85 = (raw: Uint8Array): Uint8Array => {
      const chars: string[] = [];
      let i = 0;
      while (i < raw.byteLength) {
        const rem = raw.byteLength - i;
        if (rem >= 4) {
          const v =
            ((raw[i] << 24) | (raw[i + 1] << 16) | (raw[i + 2] << 8) | raw[i + 3]) >>> 0;
          if (v === 0) {
            chars.push('z');
          } else {
            let n = v;
            const d = new Array<number>(5);
            for (let k = 4; k >= 0; k--) {
              d[k] = n % 85;
              n = Math.floor(n / 85);
            }
            for (let k = 0; k < 5; k++) chars.push(String.fromCharCode(d[k] + 33));
          }
          i += 4;
        } else {
          let v = 0;
          for (let k = 0; k < 4; k++) v = v * 256 + (k < rem ? raw[i + k] : 0);
          let n = v >>> 0;
          const d = new Array<number>(5);
          for (let k = 4; k >= 0; k--) {
            d[k] = n % 85;
            n = Math.floor(n / 85);
          }
          for (let k = 0; k < rem + 1; k++) chars.push(String.fromCharCode(d[k] + 33));
          i += rem;
        }
      }
      chars.push('~>');
      return new TextEncoder().encode(chars.join(''));
    };

    // 1. Forbidden marker hidden inside [/ASCIIHexDecode /FlateDecode] comment stream
    const hexSecretDeflated = new Uint8Array(
      deflateSync(Buffer.from('% CHAINED_HEX_SECRET_MARKER_88\nq Q\n', 'utf8'))
    );
    const hexEncoded = new TextEncoder().encode(
      Buffer.from(hexSecretDeflated).toString('hex') + '>'
    );
    const hexChainedPdf = buildPdf([
      '<< /Type /Catalog /Pages 2 0 R >>',
      '<< /Type /Pages /Kids [3 0 R] /Count 1 >>',
      '<< /Type /Page /Parent 2 0 R /MediaBox [0 0 300 300] /Contents 4 0 R >>',
      makeStreamObj(' /Filter [/ASCIIHexDecode /FlateDecode]', hexEncoded),
    ]);

    const hexReport = await verifyRedactedPdfBytes(hexChainedPdf, {
      forbiddenStrings: ['CHAINED_HEX_SECRET_MARKER_88'],
    });
    expect(hexReport.ok).toBe(false);
    expect(hexReport.verdict).toBe('leaks-detected');
    expect(hexReport.rawStreamLeakCount).toBe(1);
    expect(hexReport.decompressedStreamsScanned).toBe(1);
    expect(hexReport.skippedStreams).toBe(0);

    // 2. Forbidden marker hidden inside [/ASCII85Decode /FlateDecode] comment stream
    const a85SecretDeflated = new Uint8Array(
      deflateSync(Buffer.from('% CHAINED_A85_SECRET_MARKER_99\nq Q\n', 'utf8'))
    );
    const a85Encoded = encodeAscii85(a85SecretDeflated);
    const a85ChainedPdf = buildPdf([
      '<< /Type /Catalog /Pages 2 0 R >>',
      '<< /Type /Pages /Kids [3 0 R] /Count 1 >>',
      '<< /Type /Page /Parent 2 0 R /MediaBox [0 0 300 300] /Contents 4 0 R >>',
      makeStreamObj(' /Filter [/ASCII85Decode /FlateDecode]', a85Encoded),
    ]);

    const a85Report = await verifyRedactedPdfBytes(a85ChainedPdf, {
      forbiddenStrings: ['CHAINED_A85_SECRET_MARKER_99'],
    });
    expect(a85Report.ok).toBe(false);
    expect(a85Report.verdict).toBe('leaks-detected');
    expect(a85Report.rawStreamLeakCount).toBe(1);
    expect(a85Report.decompressedStreamsScanned).toBe(1);
    expect(a85Report.skippedStreams).toBe(0);

    // 3. Valid /LZWDecode stream ("q Q" encoded with 9-bit MSB LZW: Clear=256,'q',' ','Q',EOD=257)
    // MUST fail closed with unverified-skipped-streams before invoking PDF.js!
    const validLzwQ = new Uint8Array([0x80, 0x1c, 0x44, 0x05, 0x18, 0x08]);
    const lzwPdf = buildPdf([
      '<< /Type /Catalog /Pages 2 0 R >>',
      '<< /Type /Pages /Kids [3 0 R] /Count 1 >>',
      '<< /Type /Page /Parent 2 0 R /MediaBox [0 0 300 300] /Contents 4 0 R >>',
      makeStreamObj(' /Filter /LZWDecode', validLzwQ),
    ]);
    const lzwReport = await verifyRedactedPdfBytes(lzwPdf, {
      forbiddenStrings: ['UNINSPECTED_SECRET'],
    });
    expect(lzwReport.ok).toBe(false);
    expect(lzwReport.verdict).toBe('unverified-skipped-streams');
    expect(lzwReport.skippedStreams).toBe(1);

    // 4. Verify CLI exits 1 on BOTH chained-filter leak AND unsupported skipped stream
    const cliPath = path.join(PKG_ROOT, 'src', 'cli.mjs');
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'pdf-redact-chained-'));
    try {
      const hexFile = path.join(tmpDir, 'chained-hex.pdf');
      const lzwFile = path.join(tmpDir, 'lzw-skipped.pdf');
      fs.writeFileSync(hexFile, hexChainedPdf);
      fs.writeFileSync(lzwFile, lzwPdf);

      let hexExit = 0;
      let hexOut = '';
      try {
        execFileSync(
          process.execPath,
          [cliPath, hexFile, '--forbid', 'CHAINED_HEX_SECRET_MARKER_88', '--json'],
          { encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'] }
        );
      } catch (err: unknown) {
        const e = err as { status?: number; stdout?: string };
        hexExit = e.status ?? -1;
        hexOut = String(e.stdout || '');
      }
      expect(hexExit).toBe(1);
      expect(JSON.parse(hexOut).verdict).toBe('leaks-detected');

      let lzwExit = 0;
      let lzwOut = '';
      try {
        execFileSync(process.execPath, [cliPath, lzwFile, '--json'], {
          encoding: 'utf8',
          stdio: ['ignore', 'pipe', 'pipe'],
        });
      } catch (err: unknown) {
        const e = err as { status?: number; stdout?: string };
        lzwExit = e.status ?? -1;
        lzwOut = String(e.stdout || '');
      }
      expect(lzwExit).toBe(1);
      const lzwJson = JSON.parse(lzwOut);
      expect(lzwJson.ok).toBe(false);
      expect(lzwJson.verdict).toBe('unverified-skipped-streams');
      expect(lzwJson.skippedStreams).toBe(1);
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }

    // 5. Rasterized /Subtype /Image /Filter /DCTDecode image stream still verifies clean
    const tinyJpeg = Uint8Array.from(
      Buffer.from(
        '/9j/4AAQSkZJRgABAQAAAQABAAD/2wBDAAgGBgcGBQgHBwcJCQgKDBQNDAsLDBkSEw8UHRofHh0aHBwgJC4nICIsIxwcKDcpLDAxNDQ0Hyc5PTgyPC4zNDL/wAALCAABAAEBAREA/8QAFAABAAAAAAAAAAAAAAAAAAAAAP/EABQQAQAAAAAAAAAAAAAAAAAAAAD/2gAIAQEAAD8AP//Z',
        'base64'
      )
    );
    const rasterPdf = buildPdf([
      '<< /Type /Catalog /Pages 2 0 R >>',
      '<< /Type /Pages /Kids [3 0 R] /Count 1 >>',
      '<< /Type /Page /Parent 2 0 R /MediaBox [0 0 100 100] /Resources << /XObject << /Im0 5 0 R >> >> /Contents 4 0 R >>',
      makeStreamObj('', new TextEncoder().encode('q 100 0 0 100 0 0 cm /Im0 Do Q')),
      makeStreamObj(
        ' /Type /XObject /Subtype /Image /Width 1 /Height 1 /ColorSpace /DeviceGray /BitsPerComponent 8 /Filter /DCTDecode',
        tinyJpeg
      ),
    ]);
    const rasterReport = await verifyRedactedPdfBytes(rasterPdf);
    expect(rasterReport.ok).toBe(true);
    expect(rasterReport.verdict).toBe('verified-zero-text');
    expect(rasterReport.skippedStreams).toBe(0);
  });

  it('defeats stream-dict array/key spoofing, stream+space+CRLF, comments/large dicts, duplicate /Filter|/Subtype, and embedded endstream with direct /Length', async () => {
    const enc = new TextEncoder();

    // 1. /Dummy [/Subtype /Image /Filter /DCTDecode] inside a Flate stream dict MUST NOT spoof image passthrough
    const spoofSecret = 'ARRAY_SPOOF_SECRET_101';
    const spoofPayload = new Uint8Array(deflateSync(Buffer.from(`% ${spoofSecret}\nq Q\n`, 'utf8')));
    expect(Buffer.from(spoofPayload).includes(Buffer.from(spoofSecret, 'ascii'))).toBe(false);
    const spoofPdf = buildPdf([
      '<< /Type /Catalog /Pages 2 0 R >>',
      '<< /Type /Pages /Kids [3 0 R] /Count 1 >>',
      '<< /Type /Page /Parent 2 0 R /MediaBox [0 0 300 300] /Contents 4 0 R >>',
      makeStreamObj(
        ' /Dummy [/Subtype /Image /Filter /DCTDecode] /Note (fake >> <<) /Filter /FlateDecode',
        spoofPayload
      ),
    ]);
    const spoofReport = await verifyRedactedPdfBytes(spoofPdf, {
      forbiddenStrings: [spoofSecret],
    });
    expect(spoofReport.ok).toBe(false);
    expect(spoofReport.verdict).toBe('leaks-detected');
    expect(spoofReport.rawStreamLeakCount).toBe(1);
    expect(spoofReport.decompressedStreamsScanned).toBe(1);
    expect(spoofReport.skippedStreams).toBe(0);

    // 2. Legal `stream \r\n` (space before CRLF) + `%` comment between `>>` and `stream` + >32 KiB dict
    const crlfSecret = 'SPACE_CRLF_SECRET_202';
    const crlfPayload = new Uint8Array(deflateSync(Buffer.from(`% ${crlfSecret}\nq Q\n`, 'utf8')));
    const bigPad = 'A'.repeat(40 * 1024);
    const crlfHead = enc.encode(
      `<< /Pad (${bigPad}) /Length ${crlfPayload.byteLength} /Filter /FlateDecode >> % comment before stream\nstream \r\n`
    );
    const crlfTail = enc.encode('\r\nendstream');
    const crlfStreamObj = new Uint8Array(
      crlfHead.byteLength + crlfPayload.byteLength + crlfTail.byteLength
    );
    crlfStreamObj.set(crlfHead, 0);
    crlfStreamObj.set(crlfPayload, crlfHead.byteLength);
    crlfStreamObj.set(crlfTail, crlfHead.byteLength + crlfPayload.byteLength);

    const crlfPdf = buildPdf([
      '<< /Type /Catalog /Pages 2 0 R >>',
      '<< /Type /Pages /Kids [3 0 R] /Count 1 >>',
      '<< /Type /Page /Parent 2 0 R /MediaBox [0 0 300 300] /Contents 4 0 R >>',
      crlfStreamObj,
    ]);
    const crlfReport = await verifyRedactedPdfBytes(crlfPdf, {
      forbiddenStrings: [crlfSecret],
    });
    expect(crlfReport.ok).toBe(false);
    expect(crlfReport.verdict).toBe('leaks-detected');
    expect(crlfReport.rawStreamLeakCount).toBe(1);
    expect(crlfReport.decompressedStreamsScanned).toBe(1);
    expect(crlfReport.skippedStreams).toBe(0);

    // 3. Duplicate /Filter keys MUST fail closed (skippedStreams > 0, ok: false)
    const dupFilterPayload = new Uint8Array(deflateSync(Buffer.from('q Q\n', 'utf8')));
    const dupFilterPdf = buildPdf([
      '<< /Type /Catalog /Pages 2 0 R >>',
      '<< /Type /Pages /Kids [3 0 R] /Count 1 >>',
      '<< /Type /Page /Parent 2 0 R /MediaBox [0 0 300 300] /Contents 4 0 R >>',
      makeStreamObj(' /Filter /DCTDecode /Subtype /Image /Filter /FlateDecode', dupFilterPayload),
    ]);
    const dupFilterReport = await verifyRedactedPdfBytes(dupFilterPdf);
    expect(dupFilterReport.ok).toBe(false);
    expect(dupFilterReport.skippedStreams).toBeGreaterThan(0);
    expect(dupFilterReport.verdict).toBe('unverified-skipped-streams');

    // 4. Duplicate /Subtype keys MUST also fail closed
    const dupSubtypePdf = buildPdf([
      '<< /Type /Catalog /Pages 2 0 R >>',
      '<< /Type /Pages /Kids [3 0 R] /Count 1 >>',
      '<< /Type /Page /Parent 2 0 R /MediaBox [0 0 300 300] /Contents 4 0 R >>',
      makeStreamObj(' /Subtype /Form /Subtype /Image /Filter /DCTDecode', dupFilterPayload),
    ]);
    const dupSubtypeReport = await verifyRedactedPdfBytes(dupSubtypePdf);
    expect(dupSubtypeReport.ok).toBe(false);
    expect(dupSubtypeReport.skippedStreams).toBeGreaterThan(0);

    // 5. Binary Flate stream containing literal `endstream` before compressed secret (with direct /Length +N)
    const embeddedSecret = 'POST_EMBEDDED_ENDSTREAM_SECRET_505';
    const embeddedPayload = await new Promise<Uint8Array>((resolve, reject) => {
      const chunks: Buffer[] = [];
      const def = createDeflate({ level: 0 });
      def.on('data', (c: Buffer) => chunks.push(c));
      def.on('error', reject);
      def.on('end', () => resolve(new Uint8Array(Buffer.concat(chunks))));
      def.write(Buffer.from('% fake endstream marker inside stream bytes\n', 'utf8'));
      def.flush(zlibConstants.Z_SYNC_FLUSH, () => {
        def.params(9, zlibConstants.Z_DEFAULT_STRATEGY, () => {
          def.end(Buffer.from(`% ${embeddedSecret}\nq Q\n`, 'utf8'));
        });
      });
    });
    expect(Buffer.from(embeddedPayload).includes(Buffer.from('endstream', 'ascii'))).toBe(true);
    expect(Buffer.from(embeddedPayload).includes(Buffer.from(embeddedSecret, 'ascii'))).toBe(false);

    const embHead = enc.encode(
      `<< /Length +${embeddedPayload.byteLength} /Filter /FlateDecode >>\nstream\n`
    );
    const embTail = enc.encode(' % comment before real endstream\nendstream');
    const embStreamObj = new Uint8Array(
      embHead.byteLength + embeddedPayload.byteLength + embTail.byteLength
    );
    embStreamObj.set(embHead, 0);
    embStreamObj.set(embeddedPayload, embHead.byteLength);
    embStreamObj.set(embTail, embHead.byteLength + embeddedPayload.byteLength);

    const embeddedPdf = buildPdf([
      '<< /Type /Catalog /Pages 2 0 R >>',
      '<< /Type /Pages /Kids [3 0 R] /Count 1 >>',
      '<< /Type /Page /Parent 2 0 R /MediaBox [0 0 300 300] /Contents 4 0 R >>',
      embStreamObj,
    ]);
    const embeddedReport = await verifyRedactedPdfBytes(embeddedPdf, {
      forbiddenStrings: [embeddedSecret],
    });
    expect(embeddedReport.ok).toBe(false);
    expect(embeddedReport.verdict).toBe('leaks-detected');
    expect(embeddedReport.rawStreamLeakCount).toBe(1);
    expect(embeddedReport.decompressedStreamsScanned).toBe(1);
    expect(embeddedReport.skippedStreams).toBe(0);
  });

  it('CLI runs cleanly when invoked via a symlink (npx / node_modules/.bin)', () => {
    const cliPath = path.join(PKG_ROOT, 'src', 'cli.mjs');
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'pdf-redact-symlink-'));
    try {
      const linkPath = path.join(tmpDir, 'pdf-redaction-verifier');
      fs.symlinkSync(cliPath, linkPath);
      const helpOut = execFileSync(process.execPath, [linkPath, '--help'], { encoding: 'utf8' });
      expect(helpOut).toContain('@origamitools/pdf-redaction-verifier');
      expect(helpOut).toContain('--forbid');
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it('fails closed on /DecodeParms /Predictor > 1 or indirect ref, allows no-op /DecodeParms, and handles Node Buffer inputs', async () => {
    // (a) Valid PNG-Up predicted FlateDecode stream (/Predictor 12 /Columns 20) -> MUST fail closed
    const predictedRow = new Uint8Array(21);
    predictedRow[0] = 2; // PNG Up filter byte
    predictedRow.set(new TextEncoder().encode('q Q                 '), 1);
    const compressedPredicted = new Uint8Array(deflateSync(Buffer.from(predictedRow)));
    const predictorPdf = buildPdf([
      '<< /Type /Catalog /Pages 2 0 R >>',
      '<< /Type /Pages /Kids [3 0 R] /Count 1 >>',
      '<< /Type /Page /Parent 2 0 R /MediaBox [0 0 300 300] /Contents 4 0 R >>',
      makeStreamObj(
        ' /Filter /FlateDecode /DecodeParms << /Predictor 12 /Columns 20 >>',
        compressedPredicted
      ),
    ]);
    const predictorReport = await verifyRedactedPdfBytes(predictorPdf, {
      forbiddenStrings: ['ANY_SECRET'],
    });
    expect(predictorReport.ok).toBe(false);
    expect(predictorReport.skippedStreams).toBeGreaterThan(0);
    expect(predictorReport.verdict).toBe('unverified-skipped-streams');

    // Indirect /DecodeParms 5 0 R MUST also fail closed
    const indirectDpPdf = buildPdf([
      '<< /Type /Catalog /Pages 2 0 R >>',
      '<< /Type /Pages /Kids [3 0 R] /Count 1 >>',
      '<< /Type /Page /Parent 2 0 R /MediaBox [0 0 300 300] /Contents 4 0 R >>',
      makeStreamObj(' /Filter /FlateDecode /DecodeParms 5 0 R', compressedPredicted),
      '<< /Predictor 12 /Columns 20 >>',
    ]);
    const indirectDpReport = await verifyRedactedPdfBytes(indirectDpPdf);
    expect(indirectDpReport.ok).toBe(false);
    expect(indirectDpReport.skippedStreams).toBeGreaterThan(0);
    expect(indirectDpReport.verdict).toBe('unverified-skipped-streams');

    // (b) No-op /DecodeParms << >> and /DecodeParms << /Predictor 1 >> still pass cleanly
    const cleanCompressed = new Uint8Array(deflateSync(Buffer.from('q Q\n', 'utf8')));
    const emptyDpPdf = buildPdf([
      '<< /Type /Catalog /Pages 2 0 R >>',
      '<< /Type /Pages /Kids [3 0 R] /Count 1 >>',
      '<< /Type /Page /Parent 2 0 R /MediaBox [0 0 300 300] /Contents 4 0 R >>',
      makeStreamObj(' /Filter /FlateDecode /DecodeParms << >>', cleanCompressed),
    ]);
    const emptyDpReport = await verifyRedactedPdfBytes(emptyDpPdf);
    expect(emptyDpReport.ok).toBe(true);
    expect(emptyDpReport.verdict).toBe('verified-zero-text');
    expect(emptyDpReport.skippedStreams).toBe(0);

    const pred1Pdf = buildPdf([
      '<< /Type /Catalog /Pages 2 0 R >>',
      '<< /Type /Pages /Kids [3 0 R] /Count 1 >>',
      '<< /Type /Page /Parent 2 0 R /MediaBox [0 0 300 300] /Contents 4 0 R >>',
      makeStreamObj(' /Filter /FlateDecode /DecodeParms << /Predictor 1 >>', cleanCompressed),
    ]);
    const pred1Report = await verifyRedactedPdfBytes(pred1Pdf);
    expect(pred1Report.ok).toBe(true);
    expect(pred1Report.verdict).toBe('verified-zero-text');
    expect(pred1Report.skippedStreams).toBe(0);

    // (c) Passing a Node Buffer directly verifies identically to plain Uint8Array
    const leakingUint8 = makeFakeBlackBoxOverlayPdf('NODE_BUFFER_LEAK_777');
    const leakingBuffer = Buffer.from(leakingUint8);
    expect(Buffer.isBuffer(leakingBuffer)).toBe(true);

    const uint8Report = await verifyRedactedPdfBytes(leakingUint8, {
      forbiddenStrings: ['NODE_BUFFER_LEAK_777'],
    });
    const bufferReport = await verifyRedactedPdfBytes(leakingBuffer, {
      forbiddenStrings: ['NODE_BUFFER_LEAK_777'],
    });
    expect(bufferReport).toEqual(uint8Report);
    expect(bufferReport.ok).toBe(false);
    expect(bufferReport.verdict).toBe('leaks-detected');
    expect(bufferReport.extractedTextItemCount).toBeGreaterThan(0);

    const cleanBufferReport = await verifyRedactedPdfBytes(Buffer.from(makeCleanBlankPdf()));
    expect(cleanBufferReport.ok).toBe(true);
    expect(cleanBufferReport.verdict).toBe('verified-zero-text');
  });
});
