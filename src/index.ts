// @origamitools/pdf-redaction-verifier (MIT License)
// Standalone trust-critical verifier: independently reopens final PDF bytes using PDF.js
// and audits extractable text items, annotations/forms, document metadata, outlines,
// attachments, incremental revisions, and residual XMP/metadata streams.

export interface PdfRedactionVerifyOptions {
  /** Optional list of forbidden strings to hunt across raw bytes and decompressed PDF streams (UTF-8, Latin-1, UTF-16BE raw & hex). */
  forbiddenStrings?: string[];
  /** Maximum decompressed bytes per individual PDF stream (default 16 MiB). */
  maxStreamDecompressBytes?: number;
  /** Maximum cumulative decompressed bytes across all streams (default 64 MiB). */
  maxTotalDecompressBytes?: number;
  /** Maximum number of PDF streams inspected before tripping the resource cap (default 10000). */
  maxStreams?: number;
  /** Opt in to populate sampleLeakedSnippets with extracted text/metadata snippets (default false to prevent leaking secrets in CI logs). */
  includeSamples?: boolean;
}

export interface PdfRedactionFinding {
  type: string;
  page?: number;
  detail?: string;
}

export interface PdfRedactionVerificationReport {
  ok: boolean;
  pageCount: number;
  extractedTextItemCount: number;
  annotationLeakCount: number;
  metadataLeakCount: number;
  outlineLeakCount: number;
  attachmentLeakCount: number;
  rawStreamLeakCount: number;
  decompressedStreamsScanned: number;
  skippedStreams: number;
  budgetExceeded: boolean;
  failedChecks: string[];
  findings: PdfRedactionFinding[];
  sampleLeakedSnippets: string[];
  incrementalEofCount: number;
  hasXmpMetadataStream: boolean;
  verdict: 'verified-zero-text' | 'leaks-detected' | 'unverified-skipped-streams' | 'inconclusive';
}

const MAX_TREE_RECURSION_DEPTH = 128;

interface OutlineCollectionResult {
  count: number;
  samples: string[];
  depthExceeded: boolean;
}

function collectOutlineTitles(
  items: unknown[] | null | undefined,
  result: OutlineCollectionResult,
  seen: Set<unknown> = new Set(),
  depth = 0,
  maxDepth = MAX_TREE_RECURSION_DEPTH
): void {
  if (!Array.isArray(items)) return;
  if (depth > maxDepth) {
    result.depthExceeded = true;
    return;
  }
  for (const item of items) {
    if (!item || typeof item !== 'object') continue;
    if (seen.has(item)) continue;
    seen.add(item);
    const rec = item as {
      title?: unknown;
      url?: unknown;
      unsafeUrl?: unknown;
      items?: unknown[];
    };
    result.count++;
    const title = typeof rec.title === 'string' ? rec.title.trim() : '';
    const url =
      typeof rec.url === 'string' && rec.url.trim()
        ? rec.url.trim()
        : typeof rec.unsafeUrl === 'string' && rec.unsafeUrl.trim()
          ? rec.unsafeUrl.trim()
          : '';
    result.samples.push(title || url || '(untitled)');
    if (Array.isArray(rec.items) && rec.items.length > 0) {
      collectOutlineTitles(rec.items, result, seen, depth + 1, maxDepth);
    }
  }
}

function extractStringValues(value: unknown, out: string[], depth = 0): void {
  if (value == null || depth > 4) return;
  if (typeof value === 'string') {
    const trimmed = value.trim();
    if (trimmed) out.push(trimmed);
    return;
  }
  if (Array.isArray(value)) {
    for (const item of value) extractStringValues(item, out, depth + 1);
    return;
  }
  if (typeof value === 'object') {
    const rec = value as Record<string, unknown>;
    for (const k of ['str', 'displayValue', 'exportValue', 'value', 'defaultValue', 'name']) {
      if (k in rec) extractStringValues(rec[k], out, depth + 1);
    }
  }
}

function collectStructTreeText(
  node: unknown,
  pageNum: number,
  seen: Set<unknown>,
  onLeak: (snippet: string) => void,
  onDepthExceeded?: () => void,
  depth = 0,
  maxDepth = MAX_TREE_RECURSION_DEPTH
): void {
  if (!node || typeof node !== 'object' || seen.has(node)) return;
  if (depth > maxDepth) {
    onDepthExceeded?.();
    return;
  }
  seen.add(node);
  const rec = node as {
    alt?: unknown;
    actualText?: unknown;
    expanded?: unknown;
    e?: unknown;
    title?: unknown;
    t?: unknown;
    children?: unknown[];
  };
  if (typeof rec.alt === 'string' && rec.alt.trim()) {
    onLeak(`p${pageNum} struct.alt: ${rec.alt.trim()}`);
  }
  if (typeof rec.actualText === 'string' && rec.actualText.trim()) {
    onLeak(`p${pageNum} struct.actualText: ${rec.actualText.trim()}`);
  }
  if (typeof rec.expanded === 'string' && rec.expanded.trim()) {
    onLeak(`p${pageNum} struct.expanded: ${rec.expanded.trim()}`);
  }
  if (typeof rec.e === 'string' && rec.e.trim()) {
    onLeak(`p${pageNum} struct.e: ${rec.e.trim()}`);
  }
  if (typeof rec.title === 'string' && rec.title.trim()) {
    onLeak(`p${pageNum} struct.title: ${rec.title.trim()}`);
  }
  if (typeof rec.t === 'string' && rec.t.trim()) {
    onLeak(`p${pageNum} struct.t: ${rec.t.trim()}`);
  }
  if (Array.isArray(rec.children)) {
    for (const child of rec.children) {
      collectStructTreeText(child, pageNum, seen, onLeak, onDepthExceeded, depth + 1, maxDepth);
    }
  }
}

const ANNOT_TEXT_KEYS = [
  'textContent',
  'contentsObj',
  'titleObj',
  'alternativeText',
  'fieldName',
  'buttonValue',
  'exportValue',
  'contents',
  'title',
  'subject',
  'url',
  'unsafeUrl',
  'fieldValue',
  'defaultFieldValue',
  'options',
  'richText',
] as const;

const STANDARD_ANNOT_SUBTYPES = new Set([
  'Text',
  'Link',
  'FreeText',
  'Line',
  'Square',
  'Circle',
  'Polygon',
  'PolyLine',
  'Highlight',
  'Underline',
  'Squiggly',
  'StrikeOut',
  'Stamp',
  'Caret',
  'Ink',
  'Popup',
  'FileAttachment',
  'Sound',
  'Movie',
  'Widget',
  'Screen',
  'PrinterMark',
  'TrapNet',
  'Watermark',
  '3D',
  'Redact',
]);

const KNOWN_PDF_FILTER_NAMES = new Set([
  'FlateDecode',
  'ASCIIHexDecode',
  'ASCII85Decode',
  'LZWDecode',
  'RunLengthDecode',
  'DCTDecode',
  'JPXDecode',
  'CCITTFaxDecode',
  'JBIG2Decode',
  'Crypt',
]);

const XMP_SIGNATURE_RE = /<x:xmpmeta|<\?xpacket|<rdf:RDF|\/Subtype\s*\/XML|\/Type\s*\/Metadata/i;
const DEFAULT_MAX_STREAM_BYTES = 16 * 1024 * 1024;
const DEFAULT_MAX_TOTAL_BYTES = 64 * 1024 * 1024;
const DEFAULT_MAX_STREAMS = 10_000;

interface ZlibLike {
  inflateSync: (buf: Uint8Array, opts?: { maxOutputLength?: number }) => Uint8Array;
  inflateRawSync: (buf: Uint8Array, opts?: { maxOutputLength?: number }) => Uint8Array;
}

async function loadOptionalNodeZlib(): Promise<ZlibLike | null> {
  try {
    const spec = 'node:' + 'zlib';
    const mod = (await import(/* @vite-ignore */ spec)) as Partial<ZlibLike>;
    if (typeof mod.inflateSync === 'function' && typeof mod.inflateRawSync === 'function') {
      return mod as ZlibLike;
    }
  } catch {
    // Non-Node environment; fall back to raw stream inspection only.
  }
  return null;
}

const IMAGE_CODEC_FILTERS = new Set(['DCTDecode', 'JPXDecode', 'CCITTFaxDecode', 'JBIG2Decode']);

function isPdfWhitespace(b: number): boolean {
  return b === 0x00 || b === 0x09 || b === 0x0a || b === 0x0c || b === 0x0d || b === 0x20;
}

function isPdfDelimiter(b: number): boolean {
  return (
    b === 0x28 || // (
    b === 0x29 || // )
    b === 0x3c || // <
    b === 0x3e || // >
    b === 0x5b || // [
    b === 0x5d || // ]
    b === 0x7b || // {
    b === 0x7d || // }
    b === 0x2f || // /
    b === 0x25 // %
  );
}

function hexNibble(b: number): number {
  if (b >= 0x30 && b <= 0x39) return b - 0x30;
  if (b >= 0x41 && b <= 0x46) return b - 0x41 + 10;
  if (b >= 0x61 && b <= 0x66) return b - 0x61 + 10;
  return -1;
}

function normalizePdfFilterName(name: string): string {
  const clean = name.replace(/^\//, '');
  switch (clean) {
    case 'Fl':
      return 'FlateDecode';
    case 'AHx':
      return 'ASCIIHexDecode';
    case 'A85':
      return 'ASCII85Decode';
    case 'LZW':
      return 'LZWDecode';
    case 'RL':
      return 'RunLengthDecode';
    case 'DCT':
      return 'DCTDecode';
    case 'JPX':
      return 'JPXDecode';
    case 'CCF':
      return 'CCITTFaxDecode';
    case 'JBIG2':
      return 'JBIG2Decode';
    default:
      return clean;
  }
}

function decodePdfNameBytes(bytes: Uint8Array, start: number, end: number): string {
  let out = '';
  let i = start;
  while (i < end) {
    if (bytes[i] === 0x23 && i + 2 < end) {
      const hi = hexNibble(bytes[i + 1]);
      const lo = hexNibble(bytes[i + 2]);
      if (hi >= 0 && lo >= 0) {
        out += String.fromCharCode((hi << 4) | lo);
        i += 3;
        continue;
      }
    }
    out += String.fromCharCode(bytes[i]);
    i++;
  }
  return out;
}

function skipPdfWsAndComments(buf: Uint8Array, pos: number): number {
  const len = buf.byteLength;
  while (pos < len) {
    const b = buf[pos];
    if (isPdfWhitespace(b)) {
      pos++;
      continue;
    }
    if (b === 0x25) {
      pos++;
      while (pos < len && buf[pos] !== 0x0a && buf[pos] !== 0x0d) pos++;
      continue;
    }
    break;
  }
  return pos;
}

function readPdfNameToken(buf: Uint8Array, pos: number): { name: string; next: number } | null {
  if (pos >= buf.byteLength || buf[pos] !== 0x2f) return null;
  const start = pos + 1;
  let end = start;
  while (end < buf.byteLength && !isPdfWhitespace(buf[end]) && !isPdfDelimiter(buf[end])) {
    end++;
  }
  return { name: decodePdfNameBytes(buf, start, end), next: end };
}

function isPdfHorizontalWhitespace(b: number): boolean {
  return b === 0x00 || b === 0x09 || b === 0x0c || b === 0x20;
}

function matchesAsciiAt(buf: Uint8Array, pos: number, kw: string): boolean {
  if (pos < 0 || pos + kw.length > buf.byteLength) return false;
  for (let i = 0; i < kw.length; i++) {
    if (buf[pos + i] !== kw.charCodeAt(i)) return false;
  }
  return true;
}

function matchesKeywordAt(buf: Uint8Array, pos: number, kw: string): boolean {
  if (!matchesAsciiAt(buf, pos, kw)) return false;
  const end = pos + kw.length;
  return end === buf.byteLength || isPdfWhitespace(buf[end]) || isPdfDelimiter(buf[end]);
}

function readRegularToken(buf: Uint8Array, pos: number): { token: string; next: number } | null {
  const len = buf.byteLength;
  let end = pos;
  while (end < len && !isPdfWhitespace(buf[end]) && !isPdfDelimiter(buf[end])) {
    end++;
  }
  if (end === pos) return null;
  let token = '';
  for (let i = pos; i < end; i++) token += String.fromCharCode(buf[i]);
  return { token, next: end };
}

interface PdfScanState {
  noHexCloseFrom: number;
  noParenCloseFrom: number;
  unmatchedParenPositions: Set<number>;
}

function createPdfScanState(): PdfScanState {
  return {
    noHexCloseFrom: Infinity,
    noParenCloseFrom: Infinity,
    unmatchedParenPositions: new Set(),
  };
}

function skipPdfLiteralString(
  buf: Uint8Array,
  pos: number,
  state?: PdfScanState
): { next: number; ok: boolean } {
  const len = buf.byteLength;
  if (pos >= len || buf[pos] !== 0x28) return { next: pos, ok: false };
  if (state && (pos >= state.noParenCloseFrom || state.unmatchedParenPositions.has(pos))) {
    return { next: len, ok: false };
  }
  const startPos = pos;
  const openStack = state ? [pos] : null;
  let sawClosingParen = false;
  let parenDepth = 1;
  pos++;
  while (pos < len && parenDepth > 0) {
    const b = buf[pos];
    if (b === 0x5c) {
      if (pos + 2 < len && buf[pos + 1] === 0x0d && buf[pos + 2] === 0x0a) {
        pos += 3;
      } else {
        pos += 2;
      }
      continue;
    }
    if (b === 0x28) {
      parenDepth++;
      if (openStack) openStack.push(pos);
    } else if (b === 0x29) {
      sawClosingParen = true;
      parenDepth--;
      if (openStack) openStack.pop();
    }
    pos++;
  }
  if (parenDepth === 0) {
    return { next: Math.min(pos, len), ok: true };
  }
  if (state) {
    if (!sawClosingParen) {
      if (startPos < state.noParenCloseFrom) state.noParenCloseFrom = startPos;
    } else if (openStack) {
      for (const openPos of openStack) {
        state.unmatchedParenPositions.add(openPos);
      }
    }
  }
  return { next: len, ok: false };
}

function skipPdfHexString(
  buf: Uint8Array,
  pos: number,
  state?: PdfScanState
): { next: number; ok: boolean } {
  const len = buf.byteLength;
  if (pos >= len || buf[pos] !== 0x3c) return { next: pos, ok: false };
  if (state && pos >= state.noHexCloseFrom) {
    return { next: len, ok: false };
  }
  const startPos = pos;
  pos++;
  while (pos < len && buf[pos] !== 0x3e) pos++;
  if (pos >= len) {
    if (state && startPos < state.noHexCloseFrom) {
      state.noHexCloseFrom = startPos;
    }
    return { next: len, ok: false };
  }
  return { next: pos + 1, ok: true };
}

function tryConsumeIndirectRefAfterFirstInt(
  buf: Uint8Array,
  afterFirstInt: number
): number | null {
  const genPos = skipPdfWsAndComments(buf, afterFirstInt);
  const genTok = readRegularToken(buf, genPos);
  if (!genTok || !/^\d+$/.test(genTok.token)) return null;
  const rPos = skipPdfWsAndComments(buf, genTok.next);
  const rTok = readRegularToken(buf, rPos);
  if (!rTok || rTok.token !== 'R') return null;
  return rTok.next;
}

function skipPdfValue(buf: Uint8Array, startPos: number): { next: number; ok: boolean } {
  const len = buf.byteLength;
  let pos = skipPdfWsAndComments(buf, startPos);
  if (pos >= len) return { next: pos, ok: false };

  const b = buf[pos];

  // Compound container: nested dict << ... >> or array [ ... ]
  if ((b === 0x3c && pos + 1 < len && buf[pos + 1] === 0x3c) || b === 0x5b) {
    const stack: Array<'dict' | 'array'> = [];
    if (b === 0x5b) {
      stack.push('array');
      pos += 1;
    } else {
      stack.push('dict');
      pos += 2;
    }

    while (pos < len && stack.length > 0) {
      pos = skipPdfWsAndComments(buf, pos);
      if (pos >= len) return { next: len, ok: false };
      const c = buf[pos];

      if (c === 0x3c && pos + 1 < len && buf[pos + 1] === 0x3c) {
        stack.push('dict');
        pos += 2;
        continue;
      }
      if (c === 0x3e && pos + 1 < len && buf[pos + 1] === 0x3e) {
        if (stack[stack.length - 1] !== 'dict') return { next: pos, ok: false };
        stack.pop();
        pos += 2;
        continue;
      }
      if (c === 0x5b) {
        stack.push('array');
        pos += 1;
        continue;
      }
      if (c === 0x5d) {
        if (stack[stack.length - 1] !== 'array') return { next: pos, ok: false };
        stack.pop();
        pos += 1;
        continue;
      }
      if (c === 0x28) {
        const s = skipPdfLiteralString(buf, pos);
        if (!s.ok) return { next: s.next, ok: false };
        pos = s.next;
        continue;
      }
      if (c === 0x3c) {
        const h = skipPdfHexString(buf, pos);
        if (!h.ok) return { next: h.next, ok: false };
        pos = h.next;
        continue;
      }
      if (c === 0x2f) {
        const n = readPdfNameToken(buf, pos);
        if (!n) return { next: pos, ok: false };
        pos = n.next;
        continue;
      }
      if (isPdfDelimiter(c)) {
        pos += 1;
        continue;
      }
      const tok = readRegularToken(buf, pos);
      pos = tok ? tok.next : pos + 1;
    }

    return { next: pos, ok: stack.length === 0 };
  }

  if (b === 0x28) return skipPdfLiteralString(buf, pos);
  if (b === 0x3c) return skipPdfHexString(buf, pos);
  if (b === 0x2f) {
    const n = readPdfNameToken(buf, pos);
    return n ? { next: n.next, ok: true } : { next: pos, ok: false };
  }
  if (isPdfDelimiter(b)) {
    return { next: pos, ok: false };
  }

  const tok = readRegularToken(buf, pos);
  if (!tok) return { next: pos, ok: false };
  if (/^\d+$/.test(tok.token)) {
    const refEnd = tryConsumeIndirectRefAfterFirstInt(buf, tok.next);
    if (refEnd !== null) return { next: refEnd, ok: true };
  }
  return { next: tok.next, ok: true };
}

function parseFilterValueAt(
  buf: Uint8Array,
  startPos: number
): { filters: string[]; unresolvable: boolean; next: number; ok: boolean } {
  const len = buf.byteLength;
  let pos = skipPdfWsAndComments(buf, startPos);
  if (pos >= len) return { filters: [], unresolvable: true, next: pos, ok: false };

  if (buf[pos] === 0x2f) {
    const tok = readPdfNameToken(buf, pos);
    if (!tok) return { filters: [], unresolvable: true, next: pos, ok: false };
    return { filters: [normalizePdfFilterName(tok.name)], unresolvable: false, next: tok.next, ok: true };
  }

  if (buf[pos] === 0x5b) {
    pos++;
    const filters: string[] = [];
    let unresolvable = false;
    while (pos < len) {
      pos = skipPdfWsAndComments(buf, pos);
      if (pos >= len) {
        return { filters, unresolvable: true, next: len, ok: false };
      }
      if (buf[pos] === 0x5d) {
        return { filters, unresolvable, next: pos + 1, ok: true };
      }
      if (buf[pos] === 0x2f) {
        const tok = readPdfNameToken(buf, pos);
        if (!tok) {
          return { filters, unresolvable: true, next: pos, ok: false };
        }
        filters.push(normalizePdfFilterName(tok.name));
        pos = tok.next;
      } else {
        unresolvable = true;
        const skipped = skipPdfValue(buf, pos);
        if (!skipped.ok) return { filters, unresolvable: true, next: skipped.next, ok: false };
        pos = skipped.next;
      }
    }
    return { filters, unresolvable: true, next: pos, ok: false };
  }

  const skipped = skipPdfValue(buf, pos);
  return { filters: [], unresolvable: true, next: skipped.next, ok: skipped.ok };
}

function parseDecodeParmsDictAt(
  buf: Uint8Array,
  startPos: number
): { unresolvable: boolean; next: number; ok: boolean } {
  const len = buf.byteLength;
  if (startPos + 1 >= len || buf[startPos] !== 0x3c || buf[startPos + 1] !== 0x3c) {
    return { unresolvable: true, next: startPos, ok: false };
  }
  let pos = startPos + 2;
  let unresolvable = false;
  let sawPredictor = false;

  while (pos < len) {
    pos = skipPdfWsAndComments(buf, pos);
    if (pos >= len) return { unresolvable: true, next: len, ok: false };
    if (buf[pos] === 0x3e && pos + 1 < len && buf[pos + 1] === 0x3e) {
      return { unresolvable, next: pos + 2, ok: true };
    }
    if (buf[pos] !== 0x2f) {
      return { unresolvable: true, next: pos, ok: false };
    }
    const keyTok = readPdfNameToken(buf, pos);
    if (!keyTok) return { unresolvable: true, next: pos, ok: false };

    pos = skipPdfWsAndComments(buf, keyTok.next);
    if (pos >= len) return { unresolvable: true, next: len, ok: false };

    if (keyTok.name === 'Predictor') {
      if (sawPredictor) {
        unresolvable = true;
        const skipped = skipPdfValue(buf, pos);
        if (!skipped.ok) return { unresolvable: true, next: skipped.next, ok: false };
        pos = skipped.next;
      } else {
        sawPredictor = true;
        const predTok = readRegularToken(buf, pos);
        if (predTok) {
          if (/^\d+$/.test(predTok.token)) {
            const refEnd = tryConsumeIndirectRefAfterFirstInt(buf, predTok.next);
            if (refEnd !== null) {
              unresolvable = true;
              pos = refEnd;
              continue;
            }
          }
          if (/^\+?\d+$/.test(predTok.token)) {
            const predVal = Number(predTok.token);
            if (!Number.isSafeInteger(predVal) || predVal !== 1) {
              unresolvable = true;
            }
            pos = predTok.next;
          } else {
            unresolvable = true;
            pos = predTok.next;
          }
        } else {
          unresolvable = true;
          const skipped = skipPdfValue(buf, pos);
          if (!skipped.ok) return { unresolvable: true, next: skipped.next, ok: false };
          pos = skipped.next;
        }
      }
      continue;
    }

    const skipped = skipPdfValue(buf, pos);
    if (!skipped.ok) return { unresolvable: true, next: skipped.next, ok: false };
    pos = skipped.next;
  }

  return { unresolvable: true, next: len, ok: false };
}

function parseDecodeParmsValueAt(
  buf: Uint8Array,
  startPos: number
): { unresolvable: boolean; next: number; ok: boolean } {
  const len = buf.byteLength;
  let pos = skipPdfWsAndComments(buf, startPos);
  if (pos >= len) return { unresolvable: true, next: pos, ok: false };

  if (buf[pos] === 0x3c && pos + 1 < len && buf[pos + 1] === 0x3c) {
    return parseDecodeParmsDictAt(buf, pos);
  }

  if (buf[pos] === 0x5b) {
    pos++;
    let unresolvable = false;
    while (pos < len) {
      pos = skipPdfWsAndComments(buf, pos);
      if (pos >= len) return { unresolvable: true, next: len, ok: false };
      if (buf[pos] === 0x5d) {
        return { unresolvable, next: pos + 1, ok: true };
      }
      if (buf[pos] === 0x3c && pos + 1 < len && buf[pos + 1] === 0x3c) {
        const dictRes = parseDecodeParmsDictAt(buf, pos);
        if (dictRes.unresolvable) unresolvable = true;
        if (!dictRes.ok) return { unresolvable: true, next: dictRes.next, ok: false };
        pos = dictRes.next;
      } else if (matchesKeywordAt(buf, pos, 'null')) {
        pos += 4;
      } else {
        unresolvable = true;
        const skipped = skipPdfValue(buf, pos);
        if (!skipped.ok) return { unresolvable: true, next: skipped.next, ok: false };
        pos = skipped.next;
      }
    }
    return { unresolvable: true, next: pos, ok: false };
  }

  if (matchesKeywordAt(buf, pos, 'null')) {
    return { unresolvable: false, next: pos + 4, ok: true };
  }

  // Indirect reference (e.g. `7 0 R`) or unsupported token -> fail closed
  const skipped = skipPdfValue(buf, pos);
  return { unresolvable: true, next: skipped.next, ok: skipped.ok };
}

interface StreamDictMeta {
  dictFound: boolean;
  filters: string[];
  unresolvableFilter: boolean;
  isImageStream: boolean;
  isObjStm: boolean;
  directLength: number | null;
  lengthAmbiguous: boolean;
}

function parseTopLevelStreamDict(dictSlice: Uint8Array): StreamDictMeta {
  const len = dictSlice.byteLength;
  let pos = 0;
  let filters: string[] = [];
  let sawFilterKey = false;
  let sawDecodeParmsKey = false;
  let unresolvableFilter = false;
  let sawSubtypeKey = false;
  let isImageStream = false;
  let isObjStm = false;
  let sawLengthKey = false;
  let directLength: number | null = null;
  let lengthAmbiguous = false;

  while (pos < len) {
    pos = skipPdfWsAndComments(dictSlice, pos);
    if (pos >= len) break;

    if (dictSlice[pos] !== 0x2f) {
      // Malformed top-level dictionary entry (expected /Key) -> fail closed
      unresolvableFilter = true;
      break;
    }

    const keyTok = readPdfNameToken(dictSlice, pos);
    if (!keyTok) {
      unresolvableFilter = true;
      break;
    }

    pos = skipPdfWsAndComments(dictSlice, keyTok.next);
    if (pos >= len) {
      unresolvableFilter = true;
      break;
    }

    if (keyTok.name === 'Filter') {
      if (sawFilterKey) {
        unresolvableFilter = true;
        const skipped = skipPdfValue(dictSlice, pos);
        if (!skipped.ok) break;
        pos = skipped.next;
      } else {
        sawFilterKey = true;
        const val = parseFilterValueAt(dictSlice, pos);
        filters = val.filters;
        if (val.unresolvable) unresolvableFilter = true;
        if (!val.ok) {
          unresolvableFilter = true;
          break;
        }
        pos = val.next;
      }
      continue;
    }

    if (keyTok.name === 'DecodeParms') {
      if (sawDecodeParmsKey) {
        unresolvableFilter = true;
        const skipped = skipPdfValue(dictSlice, pos);
        if (!skipped.ok) break;
        pos = skipped.next;
      } else {
        sawDecodeParmsKey = true;
        const dp = parseDecodeParmsValueAt(dictSlice, pos);
        if (dp.unresolvable) unresolvableFilter = true;
        if (!dp.ok) {
          unresolvableFilter = true;
          break;
        }
        pos = dp.next;
      }
      continue;
    }

    if (keyTok.name === 'Type') {
      if (dictSlice[pos] === 0x2f) {
        const typeTok = readPdfNameToken(dictSlice, pos);
        if (!typeTok) {
          unresolvableFilter = true;
          break;
        }
        if (typeTok.name === 'ObjStm') isObjStm = true;
        pos = typeTok.next;
      } else {
        const skipped = skipPdfValue(dictSlice, pos);
        if (!skipped.ok) {
          unresolvableFilter = true;
          break;
        }
        pos = skipped.next;
      }
      continue;
    }

    if (keyTok.name === 'Subtype') {
      if (sawSubtypeKey) {
        // Duplicate /Subtype key -> fail closed
        unresolvableFilter = true;
        isImageStream = false;
        const skipped = skipPdfValue(dictSlice, pos);
        if (!skipped.ok) break;
        pos = skipped.next;
      } else {
        sawSubtypeKey = true;
        if (dictSlice[pos] === 0x2f) {
          const subTok = readPdfNameToken(dictSlice, pos);
          if (!subTok) {
            unresolvableFilter = true;
            break;
          }
          isImageStream = subTok.name === 'Image';
          pos = subTok.next;
        } else {
          isImageStream = false;
          const skipped = skipPdfValue(dictSlice, pos);
          if (!skipped.ok) {
            unresolvableFilter = true;
            break;
          }
          pos = skipped.next;
        }
      }
      continue;
    }

    if (keyTok.name === 'Length') {
      if (sawLengthKey) {
        lengthAmbiguous = true;
        directLength = null;
        const skipped = skipPdfValue(dictSlice, pos);
        if (!skipped.ok) {
          unresolvableFilter = true;
          break;
        }
        pos = skipped.next;
      } else {
        sawLengthKey = true;
        const lenTok = readRegularToken(dictSlice, pos);
        if (lenTok) {
          if (/^\d+$/.test(lenTok.token)) {
            const refEnd = tryConsumeIndirectRefAfterFirstInt(dictSlice, lenTok.next);
            if (refEnd !== null) {
              // Indirect /Length N G R cannot be verified safely against embedded endstream -> fail closed
              directLength = null;
              pos = refEnd;
              continue;
            }
          }
          if (/^\+?\d+$/.test(lenTok.token)) {
            const parsedLen = Number(lenTok.token);
            if (Number.isSafeInteger(parsedLen) && parsedLen >= 0) {
              directLength = parsedLen;
            } else {
              lengthAmbiguous = true;
            }
            pos = lenTok.next;
          } else {
            lengthAmbiguous = true;
            pos = lenTok.next;
          }
        } else {
          lengthAmbiguous = true;
          const skipped = skipPdfValue(dictSlice, pos);
          if (!skipped.ok) {
            unresolvableFilter = true;
            break;
          }
          pos = skipped.next;
        }
      }
      continue;
    }

    const skipped = skipPdfValue(dictSlice, pos);
    if (!skipped.ok) {
      unresolvableFilter = true;
      break;
    }
    pos = skipped.next;
  }

  return {
    dictFound: true,
    filters,
    unresolvableFilter,
    isImageStream,
    isObjStm,
    directLength,
    lengthAmbiguous,
  };
}

interface DecodeStepResult {
  data: Uint8Array | null;
  budgetExceeded: boolean;
}

function decodeAsciiHex(slice: Uint8Array, maxOutputBytes: number): DecodeStepResult {
  const out: number[] = [];
  let highNibble = -1;

  for (let i = 0; i < slice.byteLength; i++) {
    const b = slice[i];
    if (isPdfWhitespace(b)) continue;
    if (b === 0x3e) break; // '>' EOD
    const nib = hexNibble(b);
    if (nib < 0) return { data: null, budgetExceeded: false };
    if (highNibble < 0) {
      highNibble = nib;
    } else {
      if (out.length >= maxOutputBytes) return { data: null, budgetExceeded: true };
      out.push((highNibble << 4) | nib);
      highNibble = -1;
    }
  }

  if (highNibble >= 0) {
    if (out.length >= maxOutputBytes) return { data: null, budgetExceeded: true };
    out.push(highNibble << 4);
  }

  return { data: Uint8Array.from(out), budgetExceeded: false };
}

function decodeAscii85(slice: Uint8Array, maxOutputBytes: number): DecodeStepResult {
  const out: number[] = [];
  let tuple = 0;
  let groupCount = 0;

  for (let i = 0; i < slice.byteLength; i++) {
    const b = slice[i];
    if (isPdfWhitespace(b)) continue;
    if (b === 0x7e) break; // '~>' EOD
    if (b === 0x7a) {
      if (groupCount !== 0) return { data: null, budgetExceeded: false };
      if (out.length + 4 > maxOutputBytes) return { data: null, budgetExceeded: true };
      out.push(0, 0, 0, 0);
      continue;
    }
    if (b < 0x21 || b > 0x75) return { data: null, budgetExceeded: false };
    tuple = tuple * 85 + (b - 33);
    groupCount++;
    if (groupCount === 5) {
      if (tuple > 0xffffffff) return { data: null, budgetExceeded: false };
      if (out.length + 4 > maxOutputBytes) return { data: null, budgetExceeded: true };
      const v = tuple >>> 0;
      out.push((v >>> 24) & 0xff, (v >>> 16) & 0xff, (v >>> 8) & 0xff, v & 0xff);
      tuple = 0;
      groupCount = 0;
    }
  }

  if (groupCount === 1) return { data: null, budgetExceeded: false };
  if (groupCount >= 2) {
    for (let k = groupCount; k < 5; k++) tuple = tuple * 85 + 84;
    if (tuple > 0xffffffff) return { data: null, budgetExceeded: false };
    const emitCount = groupCount - 1;
    if (out.length + emitCount > maxOutputBytes) return { data: null, budgetExceeded: true };
    const v = tuple >>> 0;
    if (groupCount >= 2) out.push((v >>> 24) & 0xff);
    if (groupCount >= 3) out.push((v >>> 16) & 0xff);
    if (groupCount >= 4) out.push((v >>> 8) & 0xff);
  }

  return { data: Uint8Array.from(out), budgetExceeded: false };
}

function isZlibBudgetError(err: unknown): boolean {
  if (!err || typeof err !== 'object') return false;
  const rec = err as { code?: unknown; name?: unknown; message?: unknown };
  if (rec.code === 'ERR_BUFFER_TOO_LARGE') return true;
  if (rec.name === 'RangeError') return true;
  if (
    typeof rec.message === 'string' &&
    /maxOutputLength|buffer larger|output length|too large/i.test(rec.message)
  ) {
    return true;
  }
  return false;
}

function inflateZlibBounded(
  zlib: ZlibLike | null,
  input: Uint8Array,
  maxOutputLength: number
): DecodeStepResult {
  if (!zlib) return { data: null, budgetExceeded: false };
  try {
    return { data: zlib.inflateSync(input, { maxOutputLength }), budgetExceeded: false };
  } catch (err) {
    if (isZlibBudgetError(err)) {
      return { data: null, budgetExceeded: true };
    }
    try {
      return { data: zlib.inflateRawSync(input, { maxOutputLength }), budgetExceeded: false };
    } catch (rawErr) {
      return { data: null, budgetExceeded: isZlibBudgetError(rawErr) };
    }
  }
}

interface RawStreamBlock {
  slice: Uint8Array;
  dataStart: number;
  dataEnd: number;
  dictFound: boolean;
  filters: string[];
  unresolvableFilter: boolean;
  unresolvableBoundary: boolean;
  isImageStream: boolean;
  isObjStm: boolean;
}

function findEndstreamPos(buf: Uint8Array, from: number): number {
  const len = buf.byteLength;
  let i = from;
  while (i + 9 <= len) {
    if (buf[i] === 0x65 && matchesKeywordAt(buf, i, 'endstream')) {
      return i;
    }
    i++;
  }
  return -1;
}

function resolveStreamDataBounds(
  pdfBytes: Uint8Array,
  streamKeywordEnd: number,
  dictMeta: StreamDictMeta,
  allowBareStream: boolean
): {
  matched: boolean;
  dataStart: number;
  dataEnd: number;
  nextScanPos: number;
  unresolvableBoundary: boolean;
} {
  const len = pdfBytes.byteLength;
  let wsEnd = streamKeywordEnd;
  while (wsEnd < len && isPdfHorizontalWhitespace(pdfBytes[wsEnd])) wsEnd++;

  let hasEol = false;
  let dataStart = streamKeywordEnd;
  if (wsEnd < len && pdfBytes[wsEnd] === 0x0d && wsEnd + 1 < len && pdfBytes[wsEnd + 1] === 0x0a) {
    dataStart = wsEnd + 2;
    hasEol = true;
  } else if (wsEnd < len && (pdfBytes[wsEnd] === 0x0a || pdfBytes[wsEnd] === 0x0d)) {
    dataStart = wsEnd + 1;
    hasEol = true;
  } else if (!allowBareStream) {
    return {
      matched: false,
      dataStart: streamKeywordEnd,
      dataEnd: streamKeywordEnd,
      nextScanPos: streamKeywordEnd,
      unresolvableBoundary: true,
    };
  }

  const tryDirectLength = (candidateStart: number, directLength: number) => {
    const expectedEnd = candidateStart + directLength;
    if (expectedEnd > len) return null;
    const afterEnd = skipPdfWsAndComments(pdfBytes, expectedEnd);
    if (matchesKeywordAt(pdfBytes, afterEnd, 'endstream')) {
      return {
        matched: true,
        dataStart: candidateStart,
        dataEnd: expectedEnd,
        nextScanPos: afterEnd + 9,
        unresolvableBoundary: false,
      };
    }
    return null;
  };

  let directLengthFailed = false;
  if (dictMeta.dictFound && !dictMeta.lengthAmbiguous && dictMeta.directLength !== null) {
    const exact = tryDirectLength(dataStart, dictMeta.directLength);
    if (exact) return exact;
    if (!hasEol && wsEnd > streamKeywordEnd) {
      const afterWs = tryDirectLength(wsEnd, dictMeta.directLength);
      if (afterWs) return afterWs;
    }
    directLengthFailed = true;
  }

  const endIdx = findEndstreamPos(pdfBytes, dataStart);
  if (endIdx === -1) {
    return {
      matched: true,
      dataStart,
      dataEnd: len,
      nextScanPos: len,
      unresolvableBoundary: true,
    };
  }

  let dataEnd = endIdx;
  if (dataEnd > dataStart && pdfBytes[dataEnd - 1] === 0x0a) {
    dataEnd--;
    if (dataEnd > dataStart && pdfBytes[dataEnd - 1] === 0x0d) dataEnd--;
  } else if (dataEnd > dataStart && pdfBytes[dataEnd - 1] === 0x0d) {
    dataEnd--;
  }

  return {
    matched: true,
    dataStart,
    dataEnd,
    nextScanPos: endIdx + 9,
    unresolvableBoundary:
      !dictMeta.dictFound ||
      dictMeta.lengthAmbiguous ||
      dictMeta.directLength === null ||
      directLengthFailed ||
      !hasEol,
  };
}

function extractRawStreamBlocks(pdfBytes: Uint8Array): RawStreamBlock[] {
  const blocks: RawStreamBlock[] = [];
  const len = pdfBytes.byteLength;
  const scanState = createPdfScanState();
  const dictStartStack: number[] = [];
  let arrayDepth = 0;
  let lastTopDict: { start: number; end: number; balanced: boolean } | null = null;
  let pos = 0;

  while (pos < len) {
    pos = skipPdfWsAndComments(pdfBytes, pos);
    if (pos >= len) break;

    // Stream keyword immediately following a top-level << ... >> dictionary (+ optional ws/comments),
    // including stream\r\n, stream \r\n, stream\r, stream\n, and bare `stream`.
    if (lastTopDict !== null && matchesAsciiAt(pdfBytes, pos, 'stream')) {
      const meta = parseTopLevelStreamDict(pdfBytes.subarray(lastTopDict.start, lastTopDict.end));
      if (!lastTopDict.balanced) {
        meta.unresolvableFilter = true;
      }
      const bounds = resolveStreamDataBounds(pdfBytes, pos + 6, meta, true);
      blocks.push({
        slice: pdfBytes.subarray(bounds.dataStart, bounds.dataEnd),
        dataStart: bounds.dataStart,
        dataEnd: bounds.dataEnd,
        dictFound: true,
        filters: meta.filters,
        unresolvableFilter: meta.unresolvableFilter,
        unresolvableBoundary: bounds.unresolvableBoundary,
        isImageStream: meta.isImageStream,
        isObjStm: meta.isObjStm,
      });
      lastTopDict = null;
      dictStartStack.length = 0;
      arrayDepth = 0;
      pos = bounds.nextScanPos;
      continue;
    }

    const b = pdfBytes[pos];

    if (b === 0x3c && pos + 1 < len && pdfBytes[pos + 1] === 0x3c) {
      lastTopDict = null;
      dictStartStack.push(pos + 2);
      pos += 2;
      continue;
    }
    if (b === 0x3e && pos + 1 < len && pdfBytes[pos + 1] === 0x3e) {
      if (dictStartStack.length > 0) {
        const dictStart = dictStartStack.pop()!;
        const balanced = dictStartStack.length === 0 && arrayDepth === 0;
        lastTopDict = { start: dictStart, end: pos, balanced };
      } else {
        lastTopDict = null;
      }
      pos += 2;
      continue;
    }
    if (b === 0x5b) {
      lastTopDict = null;
      arrayDepth++;
      pos++;
      continue;
    }
    if (b === 0x5d) {
      lastTopDict = null;
      if (arrayDepth > 0) arrayDepth--;
      pos++;
      continue;
    }
    if (b === 0x28) {
      lastTopDict = null;
      const str = skipPdfLiteralString(pdfBytes, pos, scanState);
      pos = str.ok ? str.next : pos + 1;
      continue;
    }
    if (b === 0x3c) {
      lastTopDict = null;
      const hex = skipPdfHexString(pdfBytes, pos, scanState);
      pos = hex.ok ? hex.next : pos + 1;
      continue;
    }
    if (b === 0x2f) {
      lastTopDict = null;
      const nameTok = readPdfNameToken(pdfBytes, pos);
      pos = nameTok ? nameTok.next : pos + 1;
      continue;
    }
    if (isPdfDelimiter(b)) {
      lastTopDict = null;
      pos++;
      continue;
    }

    const tok = readRegularToken(pdfBytes, pos);
    if (!tok) {
      lastTopDict = null;
      pos++;
      continue;
    }

    if (tok.token === 'stream') {
      const missingDictMeta: StreamDictMeta = {
        dictFound: false,
        filters: [],
        unresolvableFilter: false,
        isImageStream: false,
        isObjStm: false,
        directLength: null,
        lengthAmbiguous: false,
      };
      const bounds = resolveStreamDataBounds(pdfBytes, tok.next, missingDictMeta, false);
      if (bounds.matched) {
        blocks.push({
          slice: pdfBytes.subarray(bounds.dataStart, bounds.dataEnd),
          dataStart: bounds.dataStart,
          dataEnd: bounds.dataEnd,
          dictFound: false,
          filters: [],
          unresolvableFilter: false,
          unresolvableBoundary: true,
          isImageStream: false,
          isObjStm: false,
        });
        lastTopDict = null;
        dictStartStack.length = 0;
        arrayDepth = 0;
        pos = bounds.nextScanPos;
        continue;
      }
    }

    if (
      tok.token === 'obj' ||
      tok.token === 'endobj' ||
      tok.token === 'xref' ||
      tok.token === 'trailer' ||
      tok.token === 'startxref'
    ) {
      dictStartStack.length = 0;
      arrayDepth = 0;
      lastTopDict = null;
    } else {
      lastTopDict = null;
    }

    pos = tok.next;
  }

  return blocks;
}

interface CompiledForbiddenMatcher {
  raw: string;
  lower: string;
  latin1Representable: boolean;
  utf8Variants: Uint8Array[];
  latin1Variants: Uint8Array[];
  pdfDocEncodingVariants: Uint8Array[];
  utf16beVariants: Uint8Array[];
  hexLowerVariants: string[];
}

// ISO 32000-1 Annex D.2 PDFDocEncoding Unicode -> single-byte mappings outside Latin-1 identity ranges.
const PDF_DOC_ENCODING_MAP = new Map<number, number>([
  [0x02d8, 0x18], // BREVE
  [0x02c7, 0x19], // CARON
  [0x02c6, 0x1a], // MODIFIER LETTER CIRCUMFLEX ACCENT
  [0x02d9, 0x1b], // DOT ABOVE
  [0x02dd, 0x1c], // DOUBLE ACUTE ACCENT
  [0x02db, 0x1d], // OGONEK
  [0x02da, 0x1e], // RING ABOVE
  [0x02dc, 0x1f], // SMALL TILDE
  [0x2022, 0x80], // BULLET
  [0x2020, 0x81], // DAGGER
  [0x2021, 0x82], // DOUBLE DAGGER
  [0x2026, 0x83], // HORIZONTAL ELLIPSIS
  [0x2014, 0x84], // EM DASH
  [0x2013, 0x85], // EN DASH
  [0x0192, 0x86], // LATIN SMALL LETTER F WITH HOOK
  [0x2044, 0x87], // FRACTION SLASH
  [0x2039, 0x88], // SINGLE LEFT-POINTING ANGLE QUOTATION MARK
  [0x203a, 0x89], // SINGLE RIGHT-POINTING ANGLE QUOTATION MARK
  [0x2212, 0x8a], // MINUS SIGN
  [0x2030, 0x8b], // PER MILLE SIGN
  [0x201e, 0x8c], // DOUBLE LOW-9 QUOTATION MARK
  [0x201c, 0x8d], // LEFT DOUBLE QUOTATION MARK
  [0x201d, 0x8e], // RIGHT DOUBLE QUOTATION MARK
  [0x2018, 0x8f], // LEFT SINGLE QUOTATION MARK
  [0x2019, 0x90], // RIGHT SINGLE QUOTATION MARK
  [0x201a, 0x91], // SINGLE LOW-9 QUOTATION MARK
  [0x2122, 0x92], // TRADE MARK SIGN
  [0xfb01, 0x93], // LATIN SMALL LIGATURE FI
  [0xfb02, 0x94], // LATIN SMALL LIGATURE FL
  [0x0141, 0x95], // LATIN CAPITAL LETTER L WITH STROKE
  [0x0152, 0x96], // LATIN CAPITAL LIGATURE OE
  [0x0160, 0x97], // LATIN CAPITAL LETTER S WITH CARON
  [0x0178, 0x98], // LATIN CAPITAL LETTER Y WITH DIAERESIS
  [0x017d, 0x99], // LATIN CAPITAL LETTER Z WITH CARON
  [0x0131, 0x9a], // LATIN SMALL LETTER DOTLESS I
  [0x0142, 0x9b], // LATIN SMALL LETTER L WITH STROKE
  [0x0153, 0x9c], // LATIN SMALL LIGATURE OE
  [0x0161, 0x9d], // LATIN SMALL LETTER S WITH CARON
  [0x017e, 0x9e], // LATIN SMALL LETTER Z WITH CARON
  [0x20ac, 0xa0], // EURO SIGN (€)
]);

function encodePdfDocEncodingOrNull(s: string): Uint8Array | null {
  const out = new Uint8Array(s.length);
  for (let i = 0; i < s.length; i++) {
    const c = s.charCodeAt(i);
    if (
      (c <= 0x17) ||
      (c >= 0x20 && c <= 0x7e) ||
      (c >= 0xa1 && c <= 0xff && c !== 0xad)
    ) {
      out[i] = c;
      continue;
    }
    const mapped = PDF_DOC_ENCODING_MAP.get(c);
    if (mapped === undefined) return null;
    out[i] = mapped;
  }
  return out;
}

function encodeLatin1OrNull(s: string): Uint8Array | null {
  const out = new Uint8Array(s.length);
  for (let i = 0; i < s.length; i++) {
    const c = s.charCodeAt(i);
    if (c > 0xff) return null;
    out[i] = c;
  }
  return out;
}

function encodeUtf16Be(s: string): Uint8Array {
  const out = new Uint8Array(s.length * 2);
  for (let i = 0; i < s.length; i++) {
    const c = s.charCodeAt(i);
    out[i * 2] = (c >>> 8) & 0xff;
    out[i * 2 + 1] = c & 0xff;
  }
  return out;
}

function bytesToHexLower(bytes: Uint8Array): string {
  let out = '';
  for (let i = 0; i < bytes.byteLength; i++) {
    out += bytes[i].toString(16).padStart(2, '0');
  }
  return out;
}

function foldAsciiByte(b: number): number {
  return b >= 0x41 && b <= 0x5a ? b + 32 : b;
}

function indexOfBytesAsciiCaseInsensitive(haystack: Uint8Array, needle: Uint8Array): number {
  const nLen = needle.byteLength;
  const hLen = haystack.byteLength;
  if (nLen === 0 || nLen > hLen) return -1;
  const firstFolded = foldAsciiByte(needle[0]);
  const limit = hLen - nLen;
  for (let i = 0; i <= limit; i++) {
    if (foldAsciiByte(haystack[i]) !== firstFolded) continue;
    let matched = true;
    for (let j = 1; j < nLen; j++) {
      if (foldAsciiByte(haystack[i + j]) !== foldAsciiByte(needle[j])) {
        matched = false;
        break;
      }
    }
    if (matched) return i;
  }
  return -1;
}

function indexOfUtf16BeAsciiCaseInsensitive(haystack: Uint8Array, needle: Uint8Array): number {
  const nLen = needle.byteLength;
  const hLen = haystack.byteLength;
  if (nLen < 2 || nLen % 2 !== 0 || nLen > hLen) return -1;
  const limit = hLen - nLen;
  const n0Hi = needle[0];
  const n0Lo = n0Hi === 0x00 ? foldAsciiByte(needle[1]) : needle[1];

  for (let i = 0; i <= limit; i++) {
    if (haystack[i] !== n0Hi) continue;
    const h0Lo = n0Hi === 0x00 ? foldAsciiByte(haystack[i + 1]) : haystack[i + 1];
    if (h0Lo !== n0Lo) continue;
    let matched = true;
    for (let j = 2; j < nLen; j += 2) {
      const hi = needle[j];
      if (haystack[i + j] !== hi) {
        matched = false;
        break;
      }
      const loH = hi === 0x00 ? foldAsciiByte(haystack[i + j + 1]) : haystack[i + j + 1];
      const loN = hi === 0x00 ? foldAsciiByte(needle[j + 1]) : needle[j + 1];
      if (loH !== loN) {
        matched = false;
        break;
      }
    }
    if (matched) return i;
  }
  return -1;
}

function dedupeByteArrays(arrays: Uint8Array[]): Uint8Array[] {
  const seen = new Set<string>();
  const out: Uint8Array[] = [];
  for (const arr of arrays) {
    if (arr.byteLength === 0) continue;
    const key = bytesToHexLower(arr);
    if (!seen.has(key)) {
      seen.add(key);
      out.push(arr);
    }
  }
  return out;
}

function compileForbiddenMatchers(forbiddenStrings: string[] | undefined): CompiledForbiddenMatcher[] {
  const utf8Enc = new TextEncoder();
  const seenRaw = new Set<string>();
  const compiled: CompiledForbiddenMatcher[] = [];

  for (const rawInput of forbiddenStrings || []) {
    const raw = typeof rawInput === 'string' ? rawInput.trim() : '';
    if (!raw || seenRaw.has(raw)) continue;
    seenRaw.add(raw);

    const lower = raw.toLowerCase();
    const upper = raw.toUpperCase();
    const textVariants = [...new Set([raw, lower, upper])];

    const utf8Variants = dedupeByteArrays(textVariants.map((v) => utf8Enc.encode(v)));
    const latin1List: Uint8Array[] = [];
    for (const v of textVariants) {
      const enc = encodeLatin1OrNull(v);
      if (enc) latin1List.push(enc);
    }
    const latin1Variants = dedupeByteArrays(latin1List);
    const pdfDocList: Uint8Array[] = [];
    for (const v of textVariants) {
      const enc = encodePdfDocEncodingOrNull(v);
      if (enc) pdfDocList.push(enc);
    }
    const pdfDocEncodingVariants = dedupeByteArrays(pdfDocList);
    const utf16beVariants = dedupeByteArrays(textVariants.map((v) => encodeUtf16Be(v)));

    const hexSet = new Set<string>();
    for (const arr of utf16beVariants) hexSet.add(bytesToHexLower(arr));
    for (const arr of utf8Variants) hexSet.add(bytesToHexLower(arr));
    for (const arr of latin1Variants) hexSet.add(bytesToHexLower(arr));
    for (const arr of pdfDocEncodingVariants) hexSet.add(bytesToHexLower(arr));

    compiled.push({
      raw,
      lower,
      latin1Representable: latin1Variants.length > 0,
      utf8Variants,
      latin1Variants,
      pdfDocEncodingVariants,
      utf16beVariants,
      hexLowerVariants: [...hexSet],
    });
  }

  return compiled;
}

function extractNormalizedHexStrings(buf: Uint8Array): string[] {
  const len = buf.byteLength;
  const out: string[] = [];
  let i = 0;
  while (i < len) {
    if (buf[i] === 0x3c) {
      if (i + 1 < len && buf[i + 1] === 0x3c) {
        i += 2;
        continue;
      }
      let j = i + 1;
      let hex = '';
      let valid = true;
      while (j < len && buf[j] !== 0x3e) {
        const b = buf[j];
        if (isPdfWhitespace(b)) {
          j++;
          continue;
        }
        if (hexNibble(b) < 0) {
          valid = false;
          break;
        }
        hex += String.fromCharCode(foldAsciiByte(b));
        j++;
      }
      if (valid && j < len && buf[j] === 0x3e && hex.length >= 1) {
        if (hex.length % 2 === 1) hex += '0';
        out.push(hex);
      }
      i = j < len && buf[j] === 0x3c ? j : j + 1;
      continue;
    }
    i++;
  }
  return out;
}

function extractUtf16BeBomStringsLower(buf: Uint8Array): string[] {
  const len = buf.byteLength;
  const out: string[] = [];
  const utf16BeDecoder = new TextDecoder('utf-16be', { fatal: false });
  for (let i = 0; i + 3 < len; i++) {
    if (buf[i] === 0xfe && buf[i + 1] === 0xff) {
      let end = i + 2;
      const maxEnd = Math.min(len, i + 2 + 4096);
      while (end + 1 < maxEnd) {
        // Stop at unescaped ')' or control end of literal string if encountered as raw 0x29 in single-byte context
        if (buf[end] === 0x29 && (end === i + 2 || buf[end - 1] !== 0x5c)) break;
        end += 2;
      }
      if (end > i + 2) {
        const evenEnd = i + 2 + Math.floor((end - (i + 2)) / 2) * 2;
        out.push(utf16BeDecoder.decode(buf.subarray(i + 2, evenEnd)).toLowerCase());
      }
      i = Math.max(i + 1, end - 1);
    }
  }
  return out;
}

class ByteChunkBuilder {
  private chunks: Uint8Array[] = [];
  private cur: Uint8Array;
  private offset = 0;
  private total = 0;

  constructor(initialCapacity = 256) {
    this.cur = new Uint8Array(initialCapacity);
  }

  get length(): number {
    return this.total;
  }

  push(b: number): void {
    if (this.offset === this.cur.byteLength) {
      this.chunks.push(this.cur);
      const nextCap = Math.min(this.cur.byteLength * 2, 1024 * 1024);
      this.cur = new Uint8Array(nextCap);
      this.offset = 0;
    }
    this.cur[this.offset++] = b;
    this.total++;
  }

  pushBytes(src: Uint8Array): void {
    let srcOff = 0;
    let rem = src.byteLength;
    while (rem > 0) {
      const avail = this.cur.byteLength - this.offset;
      if (avail === 0) {
        this.chunks.push(this.cur);
        const nextCap = Math.min(Math.max(this.cur.byteLength * 2, rem), 1024 * 1024);
        this.cur = new Uint8Array(nextCap);
        this.offset = 0;
        continue;
      }
      const copyLen = Math.min(avail, rem);
      this.cur.set(src.subarray(srcOff, srcOff + copyLen), this.offset);
      this.offset += copyLen;
      this.total += copyLen;
      srcOff += copyLen;
      rem -= copyLen;
    }
  }

  toUint8Array(): Uint8Array {
    if (this.chunks.length === 0) {
      return this.cur.subarray(0, this.offset);
    }
    const out = new Uint8Array(this.total);
    let pos = 0;
    for (const chunk of this.chunks) {
      out.set(chunk, pos);
      pos += chunk.byteLength;
    }
    if (this.offset > 0) {
      out.set(this.cur.subarray(0, this.offset), pos);
    }
    return out;
  }
}

function extractUnescapedLiteralStringBytes(
  buf: Uint8Array,
  excludedSpans?: Array<{ start: number; end: number }>
): Uint8Array | null {
  const len = buf.byteLength;
  let spans: Array<{ start: number; end: number }> | null = null;
  if (excludedSpans && excludedSpans.length > 0) {
    let sorted = true;
    for (let i = 1; i < excludedSpans.length; i++) {
      if (excludedSpans[i].start < excludedSpans[i - 1].start) {
        sorted = false;
        break;
      }
    }
    spans = sorted
      ? excludedSpans
      : [...excludedSpans].sort((a, b) => a.start - b.start);
  }
  const spanCount = spans ? spans.length : 0;
  let spanIdx = 0;

  const out = new ByteChunkBuilder();
  let curBuf = new Uint8Array(256);
  let curLen = 0;
  const pushCur = (byteVal: number) => {
    if (curLen === curBuf.byteLength) {
      const next = new Uint8Array(Math.min(curBuf.byteLength * 2, len));
      next.set(curBuf);
      curBuf = next;
    }
    curBuf[curLen++] = byteVal;
  };

  let pos = 0;

  while (pos < len) {
    if (spans) {
      while (spanIdx < spanCount && pos >= spans[spanIdx].end) {
        spanIdx++;
      }
      if (spanIdx < spanCount && pos >= spans[spanIdx].start) {
        pos = spans[spanIdx].end;
        continue;
      }
    }

    const segEnd = spans && spanIdx < spanCount ? Math.min(len, spans[spanIdx].start) : len;
    const b = buf[pos];
    if (b === 0x25) {
      // Skip PDF comment line outside literal strings
      pos++;
      while (pos < segEnd && buf[pos] !== 0x0a && buf[pos] !== 0x0d) pos++;
      continue;
    }
    if (b !== 0x28) {
      pos++;
      continue;
    }

    let parenDepth = 1;
    let sawEscape = false;
    curLen = 0;
    pos++;

    while (pos < segEnd && parenDepth > 0) {
      const c = buf[pos];
      if (c === 0x5c) {
        sawEscape = true;
        pos++;
        if (pos >= segEnd) break;
        const esc = buf[pos];
        if (esc === 0x0d) {
          // Line continuation \<CR> or \<CR><LF>
          pos++;
          if (pos < segEnd && buf[pos] === 0x0a) pos++;
          continue;
        }
        if (esc === 0x0a) {
          // Line continuation \<LF>
          pos++;
          continue;
        }
        if (esc >= 0x30 && esc <= 0x37) {
          // 1-to-3-digit octal escape \ddd
          let oct = esc - 0x30;
          pos++;
          if (pos < segEnd && buf[pos] >= 0x30 && buf[pos] <= 0x37) {
            oct = (oct << 3) | (buf[pos] - 0x30);
            pos++;
          }
          if (pos < segEnd && buf[pos] >= 0x30 && buf[pos] <= 0x37) {
            oct = (oct << 3) | (buf[pos] - 0x30);
            pos++;
          }
          pushCur(oct & 0xff);
          continue;
        }
        let decodedByte = esc;
        if (esc === 0x6e) decodedByte = 0x0a; // \n
        else if (esc === 0x72) decodedByte = 0x0d; // \r
        else if (esc === 0x74) decodedByte = 0x09; // \t
        else if (esc === 0x62) decodedByte = 0x08; // \b
        else if (esc === 0x66) decodedByte = 0x0c; // \f
        else if (esc === 0x28) decodedByte = 0x28; // \(
        else if (esc === 0x29) decodedByte = 0x29; // \)
        else if (esc === 0x5c) decodedByte = 0x5c; // \\
        // Otherwise backslash is ignored per ISO 32000-1 §7.3.4.2
        pushCur(decodedByte);
        pos++;
        continue;
      }
      if (c === 0x28) {
        parenDepth++;
        pushCur(c);
        pos++;
        continue;
      }
      if (c === 0x29) {
        parenDepth--;
        if (parenDepth > 0) pushCur(c);
        pos++;
        continue;
      }
      if (c === 0x0d) {
        pushCur(0x0a);
        pos++;
        if (pos < segEnd && buf[pos] === 0x0a) pos++;
        continue;
      }
      pushCur(c);
      pos++;
    }

    if (sawEscape && curLen > 0) {
      if (out.length > 0) {
        // Maintain 2-byte alignment for UTF-16BE while separating adjacent strings
        if (out.length % 2 === 1) out.push(0x00);
        out.push(0x00);
        out.push(0x0a);
      }
      out.pushBytes(curBuf.subarray(0, curLen));
    }
  }

  return out.length > 0 ? out.toUint8Array() : null;
}

function matchForbiddenMatchersInBytes(
  bytes: Uint8Array,
  matchers: CompiledForbiddenMatcher[],
  latin1LowerCached?: string,
  scanEscapedLiterals = true,
  excludedSpans?: Array<{ start: number; end: number }>
): number[] {
  if (matchers.length === 0 || bytes.byteLength === 0) return [];

  const utf8Lower = new TextDecoder('utf-8', { fatal: false }).decode(bytes).toLowerCase();
  const latin1Lower = latin1LowerCached ?? new TextDecoder('latin1').decode(bytes).toLowerCase();
  let normalizedHexStrings: string[] | null = null;
  let utf16BomStrings: string[] | null = null;

  const matchedIndices: number[] = [];

  for (let idx = 0; idx < matchers.length; idx++) {
    const m = matchers[idx];
    let hit = false;

    if (utf8Lower.includes(m.lower)) {
      hit = true;
    } else if (m.latin1Representable && latin1Lower.includes(m.lower)) {
      hit = true;
    }

    if (!hit) {
      for (const v of m.utf8Variants) {
        if (indexOfBytesAsciiCaseInsensitive(bytes, v) !== -1) {
          hit = true;
          break;
        }
      }
    }

    if (!hit && m.latin1Representable) {
      for (const v of m.latin1Variants) {
        if (indexOfBytesAsciiCaseInsensitive(bytes, v) !== -1) {
          hit = true;
          break;
        }
      }
    }

    if (!hit && m.pdfDocEncodingVariants.length > 0) {
      for (const v of m.pdfDocEncodingVariants) {
        if (indexOfBytesAsciiCaseInsensitive(bytes, v) !== -1) {
          hit = true;
          break;
        }
      }
    }

    if (!hit) {
      for (const v of m.utf16beVariants) {
        if (indexOfUtf16BeAsciiCaseInsensitive(bytes, v) !== -1) {
          hit = true;
          break;
        }
      }
    }

    if (!hit) {
      if (normalizedHexStrings === null) {
        normalizedHexStrings = extractNormalizedHexStrings(bytes);
      }
      for (const hexToken of normalizedHexStrings) {
        for (const hex of m.hexLowerVariants) {
          let from = 0;
          while (from <= hexToken.length - hex.length) {
            const foundIdx = hexToken.indexOf(hex, from);
            if (foundIdx === -1) break;
            if (foundIdx % 2 === 0) {
              hit = true;
              break;
            }
            from = foundIdx + 1;
          }
          if (hit) break;
        }
        if (hit) break;
      }
    }

    if (!hit) {
      if (utf16BomStrings === null) {
        utf16BomStrings = extractUtf16BeBomStringsLower(bytes);
      }
      for (const s of utf16BomStrings) {
        if (s.includes(m.lower)) {
          hit = true;
          break;
        }
      }
    }

    if (hit) matchedIndices.push(idx);
  }

  if (scanEscapedLiterals && matchedIndices.length < matchers.length) {
    const unescaped = extractUnescapedLiteralStringBytes(bytes, excludedSpans);
    if (unescaped) {
      const matchedSet = new Set(matchedIndices);
      const remainingMatchers: CompiledForbiddenMatcher[] = [];
      const remainingMap: number[] = [];
      for (let idx = 0; idx < matchers.length; idx++) {
        if (!matchedSet.has(idx)) {
          remainingMatchers.push(matchers[idx]);
          remainingMap.push(idx);
        }
      }
      const escapedHits = matchForbiddenMatchersInBytes(unescaped, remainingMatchers, undefined, false);
      for (const localIdx of escapedHits) {
        matchedIndices.push(remainingMap[localIdx]);
      }
    }
  }

  return matchedIndices;
}

function extractBalancedDictSlice(
  buf: Uint8Array,
  startPos: number
): { slice: Uint8Array; next: number } | null {
  const len = buf.byteLength;
  let pos = skipPdfWsAndComments(buf, startPos);
  if (pos + 1 >= len || buf[pos] !== 0x3c || buf[pos + 1] !== 0x3c) return null;
  const contentStart = pos + 2;
  let depth = 1;
  pos += 2;

  while (pos < len && depth > 0) {
    pos = skipPdfWsAndComments(buf, pos);
    if (pos >= len) return null;
    const c = buf[pos];
    if (c === 0x3c && pos + 1 < len && buf[pos + 1] === 0x3c) {
      depth++;
      pos += 2;
      continue;
    }
    if (c === 0x3e && pos + 1 < len && buf[pos + 1] === 0x3e) {
      depth--;
      if (depth === 0) {
        return { slice: buf.subarray(contentStart, pos), next: pos + 2 };
      }
      pos += 2;
      continue;
    }
    if (c === 0x28) {
      const s = skipPdfLiteralString(buf, pos);
      if (!s.ok) return null;
      pos = s.next;
      continue;
    }
    if (c === 0x3c) {
      const h = skipPdfHexString(buf, pos);
      if (!h.ok) return null;
      pos = h.next;
      continue;
    }
    if (c === 0x2f) {
      const n = readPdfNameToken(buf, pos);
      pos = n ? n.next : pos + 1;
      continue;
    }
    pos++;
  }

  return null;
}

function parseXrefDictPrev(
  dictSlice: Uint8Array,
  requireXrefType: boolean
): { valid: boolean; prevOffset: number | null } {
  const len = dictSlice.byteLength;
  let pos = 0;
  let isXrefType = false;
  let sawPrev = false;
  let prevOffset: number | null = null;

  while (pos < len) {
    pos = skipPdfWsAndComments(dictSlice, pos);
    if (pos >= len) break;
    if (dictSlice[pos] !== 0x2f) return { valid: false, prevOffset: null };

    const keyTok = readPdfNameToken(dictSlice, pos);
    if (!keyTok) return { valid: false, prevOffset: null };

    pos = skipPdfWsAndComments(dictSlice, keyTok.next);
    if (pos >= len) return { valid: false, prevOffset: null };

    if (keyTok.name === 'Type') {
      if (dictSlice[pos] === 0x2f) {
        const typeTok = readPdfNameToken(dictSlice, pos);
        if (!typeTok) return { valid: false, prevOffset: null };
        if (typeTok.name === 'XRef') isXrefType = true;
        pos = typeTok.next;
      } else {
        const skipped = skipPdfValue(dictSlice, pos);
        if (!skipped.ok) return { valid: false, prevOffset: null };
        pos = skipped.next;
      }
      continue;
    }

    if (keyTok.name === 'Prev') {
      if (sawPrev) return { valid: false, prevOffset: null };
      sawPrev = true;
      const valTok = readRegularToken(dictSlice, pos);
      if (!valTok || !/^\+?\d+$/.test(valTok.token)) {
        return { valid: false, prevOffset: null };
      }
      if (tryConsumeIndirectRefAfterFirstInt(dictSlice, valTok.next) !== null) {
        return { valid: false, prevOffset: null };
      }
      const parsed = Number(valTok.token);
      if (!Number.isSafeInteger(parsed) || parsed < 0) {
        return { valid: false, prevOffset: null };
      }
      prevOffset = parsed;
      pos = valTok.next;
      continue;
    }

    const skipped = skipPdfValue(dictSlice, pos);
    if (!skipped.ok) return { valid: false, prevOffset: null };
    pos = skipped.next;
  }

  if (requireXrefType && !isXrefType) {
    return { valid: false, prevOffset: null };
  }
  return { valid: true, prevOffset };
}

function parseXrefSectionAt(
  pdfBytes: Uint8Array,
  offset: number
): { valid: boolean; prevOffset: number | null } {
  const len = pdfBytes.byteLength;
  if (offset < 0 || offset >= len) return { valid: false, prevOffset: null };
  let pos = skipPdfWsAndComments(pdfBytes, offset);
  if (pos >= len) return { valid: false, prevOffset: null };

  // Case 1: Traditional cross-reference table (`xref ... trailer << ... >>`)
  if (matchesKeywordAt(pdfBytes, pos, 'xref')) {
    pos += 4;
    while (pos < len) {
      pos = skipPdfWsAndComments(pdfBytes, pos);
      if (pos >= len) return { valid: false, prevOffset: null };
      if (matchesKeywordAt(pdfBytes, pos, 'trailer')) {
        const dict = extractBalancedDictSlice(pdfBytes, pos + 7);
        if (!dict) return { valid: false, prevOffset: null };
        return parseXrefDictPrev(dict.slice, false);
      }
      if (matchesKeywordAt(pdfBytes, pos, 'startxref')) {
        return { valid: false, prevOffset: null };
      }
      const tok = readRegularToken(pdfBytes, pos);
      if (!tok) return { valid: false, prevOffset: null };
      pos = tok.next;
    }
    return { valid: false, prevOffset: null };
  }

  // Case 2: PDF 1.5+ cross-reference stream (`N G obj << /Type /XRef ... >>`)
  const objNumTok = readRegularToken(pdfBytes, pos);
  if (!objNumTok || !/^\d+$/.test(objNumTok.token)) {
    return { valid: false, prevOffset: null };
  }
  const genPos = skipPdfWsAndComments(pdfBytes, objNumTok.next);
  const genTok = readRegularToken(pdfBytes, genPos);
  if (!genTok || !/^\d+$/.test(genTok.token)) {
    return { valid: false, prevOffset: null };
  }
  const objKwPos = skipPdfWsAndComments(pdfBytes, genTok.next);
  if (!matchesKeywordAt(pdfBytes, objKwPos, 'obj')) {
    return { valid: false, prevOffset: null };
  }
  const dict = extractBalancedDictSlice(pdfBytes, objKwPos + 3);
  if (!dict) return { valid: false, prevOffset: null };
  return parseXrefDictPrev(dict.slice, true);
}

function hasTrailingEofComment(pdfBytes: Uint8Array, fromPos: number): boolean {
  const len = pdfBytes.byteLength;
  let pos = fromPos;
  let sawEof = false;
  while (pos < len) {
    const b = pdfBytes[pos];
    if (isPdfWhitespace(b)) {
      pos++;
      continue;
    }
    if (b === 0x25) {
      if (matchesAsciiAt(pdfBytes, pos, '%%EOF')) {
        sawEof = true;
      }
      pos++;
      while (pos < len && pdfBytes[pos] !== 0x0a && pdfBytes[pos] !== 0x0d) pos++;
      continue;
    }
    return false;
  }
  return sawEof;
}

function isNonEmptyAnnotsValueAt(buf: Uint8Array, afterNamePos: number): boolean {
  const len = buf.byteLength;
  const valPos = skipPdfWsAndComments(buf, afterNamePos);
  if (valPos >= len) return false;
  if (matchesKeywordAt(buf, valPos, 'null')) return false;
  if (buf[valPos] === 0x5b) {
    // Array: `[ ]` is empty; anything else inside `[ ... ]` is a non-empty /Annots entry
    const innerPos = skipPdfWsAndComments(buf, valPos + 1);
    return innerPos >= len || buf[innerPos] !== 0x5d;
  }
  // Indirect reference (e.g. `/Annots 9 0 R`) or any non-null value -> fail closed
  return true;
}

function isNonEmptyPdfContainerOrValueAt(buf: Uint8Array, afterNamePos: number): boolean {
  const len = buf.byteLength;
  const valPos = skipPdfWsAndComments(buf, afterNamePos);
  if (valPos >= len) return false;
  if (matchesKeywordAt(buf, valPos, 'null')) return false;
  if (buf[valPos] === 0x5b) {
    const innerPos = skipPdfWsAndComments(buf, valPos + 1);
    return innerPos >= len || buf[innerPos] !== 0x5d;
  }
  if (buf[valPos] === 0x3c && valPos + 1 < len && buf[valPos + 1] === 0x3c) {
    const innerPos = skipPdfWsAndComments(buf, valPos + 2);
    return !(innerPos + 1 < len && buf[innerPos] === 0x3e && buf[innerPos + 1] === 0x3e);
  }
  return true;
}

function isDictOrIndirectRefAt(buf: Uint8Array, afterNamePos: number): boolean {
  const len = buf.byteLength;
  const valPos = skipPdfWsAndComments(buf, afterNamePos);
  if (valPos >= len) return false;
  if (buf[valPos] === 0x3c && valPos + 1 < len && buf[valPos + 1] === 0x3c) {
    return true;
  }
  const firstTok = readRegularToken(buf, valPos);
  return Boolean(
    firstTok &&
      /^\d+$/.test(firstTok.token) &&
      tryConsumeIndirectRefAfterFirstInt(buf, firstTok.next) !== null
  );
}

function isNonEmptyPdfStringOrIndirectRefAt(
  buf: Uint8Array,
  afterNamePos: number,
  scanState?: PdfScanState
): boolean {
  const len = buf.byteLength;
  const valPos = skipPdfWsAndComments(buf, afterNamePos);
  if (valPos >= len) return false;
  const b = buf[valPos];
  if (b === 0x28) {
    const s = skipPdfLiteralString(buf, valPos, scanState);
    return !s.ok || s.next > valPos + 2;
  }
  if (b === 0x3c && !(valPos + 1 < len && buf[valPos + 1] === 0x3c)) {
    const h = skipPdfHexString(buf, valPos, scanState);
    if (!h.ok) return true;
    for (let i = valPos + 1; i < h.next - 1; i++) {
      if (!isPdfWhitespace(buf[i])) return true;
    }
    return false;
  }
  const firstTok = readRegularToken(buf, valPos);
  return Boolean(
    firstTok &&
      /^\d+$/.test(firstTok.token) &&
      tryConsumeIndirectRefAfterFirstInt(buf, firstTok.next) !== null
  );
}

interface StructuralMarkers {
  attachmentMarkers: string[];
  annotMarkers: string[];
  thumbnailMarkers: string[];
  actionMarkers: string[];
  metadataMarkers: string[];
  structTextMarkers: string[];
  hasEncryptMarker: boolean;
  sawOutlinesKey: boolean;
  sawOutlineFirst: boolean;
}

function createStructuralMarkers(): StructuralMarkers {
  return {
    attachmentMarkers: [],
    annotMarkers: [],
    thumbnailMarkers: [],
    actionMarkers: [],
    metadataMarkers: [],
    structTextMarkers: [],
    hasEncryptMarker: false,
    sawOutlinesKey: false,
    sawOutlineFirst: false,
  };
}

function mergeStructuralMarkers(target: StructuralMarkers, source: StructuralMarkers): void {
  target.attachmentMarkers.push(...source.attachmentMarkers);
  target.annotMarkers.push(...source.annotMarkers);
  target.thumbnailMarkers.push(...source.thumbnailMarkers);
  target.actionMarkers.push(...source.actionMarkers);
  target.metadataMarkers.push(...source.metadataMarkers);
  target.structTextMarkers.push(...source.structTextMarkers);
  if (source.hasEncryptMarker) target.hasEncryptMarker = true;
  if (source.sawOutlinesKey) target.sawOutlinesKey = true;
  if (source.sawOutlineFirst) target.sawOutlineFirst = true;
}

function inspectStructuralNameToken(
  buf: Uint8Array,
  nameTok: { name: string; next: number },
  out: StructuralMarkers,
  scanState: PdfScanState
): void {
  const len = buf.byteLength;
  const name = nameTok.name;

  if (
    name === 'AF' ||
    name === 'EmbeddedFiles' ||
    name === 'EmbeddedFile' ||
    name === 'Filespec'
  ) {
    out.attachmentMarkers.push(`/${name}`);
  } else if (name === 'EF') {
    if (isDictOrIndirectRefAt(buf, nameTok.next)) {
      out.attachmentMarkers.push('/EF');
    }
  } else if (name === 'Annots' && isNonEmptyAnnotsValueAt(buf, nameTok.next)) {
    out.annotMarkers.push('/Annots');
  } else if (name === 'Thumb' && isNonEmptyPdfContainerOrValueAt(buf, nameTok.next)) {
    out.thumbnailMarkers.push('/Thumb');
  } else if (
    (name === 'OpenAction' || name === 'AA') &&
    isNonEmptyPdfContainerOrValueAt(buf, nameTok.next)
  ) {
    out.actionMarkers.push(`/${name}`);
  } else if (name === 'URI') {
    const valPos = skipPdfWsAndComments(buf, nameTok.next);
    if (valPos >= len || !matchesKeywordAt(buf, valPos, 'null')) {
      out.actionMarkers.push('/URI');
    }
  } else if (
    (name === 'Threads' || name === 'PieceInfo') &&
    isNonEmptyPdfContainerOrValueAt(buf, nameTok.next)
  ) {
    out.metadataMarkers.push(`/${name}`);
  } else if (name === 'Encrypt' && isNonEmptyPdfContainerOrValueAt(buf, nameTok.next)) {
    out.hasEncryptMarker = true;
  } else if (
    (name === 'E' || name === 'T' || name === 'ActualText' || name === 'Alt') &&
    isNonEmptyPdfStringOrIndirectRefAt(buf, nameTok.next, scanState)
  ) {
    out.structTextMarkers.push(`/${name}`);
  } else if (name === 'Outlines' && isNonEmptyPdfContainerOrValueAt(buf, nameTok.next)) {
    out.sawOutlinesKey = true;
  } else if (name === 'First' && isDictOrIndirectRefAt(buf, nameTok.next)) {
    out.sawOutlineFirst = true;
  }
}

function scanStructuralMarkersInSlice(buf: Uint8Array): StructuralMarkers {
  const markers = createStructuralMarkers();
  const scanState = createPdfScanState();
  const len = buf.byteLength;
  let pos = 0;

  while (pos < len) {
    pos = skipPdfWsAndComments(buf, pos);
    if (pos >= len) break;
    const b = buf[pos];
    if (b === 0x28) {
      const s = skipPdfLiteralString(buf, pos, scanState);
      pos = s.ok ? s.next : pos + 1;
      continue;
    }
    if (b === 0x3c) {
      if (pos + 1 < len && buf[pos + 1] === 0x3c) {
        pos += 2;
      } else {
        const h = skipPdfHexString(buf, pos, scanState);
        pos = h.ok ? h.next : pos + 1;
      }
      continue;
    }
    if (b === 0x2f) {
      const nameTok = readPdfNameToken(buf, pos);
      if (nameTok) {
        inspectStructuralNameToken(buf, nameTok, markers, scanState);
        pos = nameTok.next;
      } else {
        pos++;
      }
      continue;
    }
    pos++;
  }

  return markers;
}

const PDF_NUMBER_RE = /^[+-]?(?:\d+\.?\d*|\.\d+)$/;

function hasPdfTextDrawingOperators(buf: Uint8Array, requireTextObject = false): boolean {
  const len = buf.byteLength;
  if (len < 3) return false;
  const scanState = createPdfScanState();
  const arrayHadStringStack: boolean[] = [];
  let inTextObject = false;
  type TokKind = 'none' | 'string' | 'array-with-string' | 'number' | 'other';
  const hist: [TokKind, TokKind, TokKind] = ['none', 'none', 'none'];
  const pushKind = (kind: TokKind) => {
    hist[2] = hist[1];
    hist[1] = hist[0];
    hist[0] = kind;
  };

  let pos = 0;
  while (pos < len) {
    pos = skipPdfWsAndComments(buf, pos);
    if (pos >= len) break;
    const b = buf[pos];

    if (b === 0x28) {
      const s = skipPdfLiteralString(buf, pos, scanState);
      if (s.ok) {
        if (arrayHadStringStack.length > 0) {
          arrayHadStringStack[arrayHadStringStack.length - 1] = true;
        } else {
          pushKind('string');
        }
        pos = s.next;
      } else {
        if (arrayHadStringStack.length === 0) pushKind('other');
        pos++;
      }
      continue;
    }

    if (b === 0x3c) {
      if (pos + 1 < len && buf[pos + 1] === 0x3c) {
        if (arrayHadStringStack.length === 0) pushKind('other');
        pos += 2;
      } else {
        const h = skipPdfHexString(buf, pos, scanState);
        if (h.ok) {
          if (arrayHadStringStack.length > 0) {
            arrayHadStringStack[arrayHadStringStack.length - 1] = true;
          } else {
            pushKind('string');
          }
          pos = h.next;
        } else {
          if (arrayHadStringStack.length === 0) pushKind('other');
          pos++;
        }
      }
      continue;
    }

    if (b === 0x5b) {
      arrayHadStringStack.push(false);
      pos++;
      continue;
    }

    if (b === 0x5d) {
      if (arrayHadStringStack.length > 0) {
        const hadStr = arrayHadStringStack.pop()!;
        if (arrayHadStringStack.length === 0) {
          pushKind(hadStr ? 'array-with-string' : 'other');
        } else if (hadStr) {
          arrayHadStringStack[arrayHadStringStack.length - 1] = true;
        }
      } else {
        pushKind('other');
      }
      pos++;
      continue;
    }

    if (b === 0x2f) {
      const nameTok = readPdfNameToken(buf, pos);
      if (arrayHadStringStack.length === 0) pushKind('other');
      pos = nameTok ? nameTok.next : pos + 1;
      continue;
    }

    if (isPdfDelimiter(b)) {
      if (arrayHadStringStack.length === 0) pushKind('other');
      pos++;
      continue;
    }

    const tok = readRegularToken(buf, pos);
    if (!tok) {
      if (arrayHadStringStack.length === 0) pushKind('other');
      pos++;
      continue;
    }

    if (arrayHadStringStack.length === 0) {
      const t = tok.token;
      if (t === 'BT') {
        inTextObject = true;
        pushKind('other');
      } else if (t === 'ET') {
        inTextObject = false;
        pushKind('other');
      } else if (!requireTextObject || inTextObject) {
        if (t === 'Tj' && hist[0] === 'string') return true;
        if (t === 'TJ' && hist[0] === 'array-with-string') return true;
        if (t === "'" && hist[0] === 'string') return true;
        if (t === '"' && hist[0] === 'string') {
          if (!requireTextObject || (hist[1] === 'number' && hist[2] === 'number')) {
            return true;
          }
        }
        pushKind(PDF_NUMBER_RE.test(t) ? 'number' : 'other');
      } else {
        pushKind(PDF_NUMBER_RE.test(t) ? 'number' : 'other');
      }
    }

    pos = tok.next;
  }

  return false;
}

interface StructureAndRevisionAudit {
  revisionCount: number;
  chainValid: boolean;
  markers: StructuralMarkers;
}

function scanPdfStructureAndRevisions(
  pdfBytes: Uint8Array,
  streamSpans: Array<{ start: number; end: number }>
): StructureAndRevisionAudit {
  const len = pdfBytes.byteLength;
  const markers = createStructuralMarkers();
  const scanState = createPdfScanState();
  const startxrefs: Array<{ xrefOffset: number; afterOffsetPos: number }> = [];
  let topLevelEofCount = 0;
  let spanIdx = 0;
  let pos = 0;

  while (pos < len) {
    while (spanIdx < streamSpans.length && pos >= streamSpans[spanIdx].end) {
      spanIdx++;
    }
    if (spanIdx < streamSpans.length && pos >= streamSpans[spanIdx].start) {
      pos = streamSpans[spanIdx].end;
      continue;
    }

    const b = pdfBytes[pos];
    if (isPdfWhitespace(b)) {
      pos++;
      continue;
    }
    if (b === 0x25) {
      if (matchesAsciiAt(pdfBytes, pos, '%%EOF')) {
        topLevelEofCount++;
      }
      pos++;
      while (pos < len && pdfBytes[pos] !== 0x0a && pdfBytes[pos] !== 0x0d) pos++;
      continue;
    }
    if (b === 0x28) {
      const s = skipPdfLiteralString(pdfBytes, pos, scanState);
      pos = s.ok ? s.next : pos + 1;
      continue;
    }
    if (b === 0x3c) {
      if (pos + 1 < len && pdfBytes[pos + 1] === 0x3c) {
        pos += 2;
      } else {
        const h = skipPdfHexString(pdfBytes, pos, scanState);
        pos = h.ok ? h.next : pos + 1;
      }
      continue;
    }
    if (b === 0x2f) {
      const nameTok = readPdfNameToken(pdfBytes, pos);
      if (nameTok) {
        inspectStructuralNameToken(pdfBytes, nameTok, markers, scanState);
        pos = nameTok.next;
      } else {
        pos++;
      }
      continue;
    }
    if (isPdfDelimiter(b)) {
      pos++;
      continue;
    }

    const tok = readRegularToken(pdfBytes, pos);
    if (!tok) {
      pos++;
      continue;
    }
    if (tok.token === 'startxref') {
      const offPos = skipPdfWsAndComments(pdfBytes, tok.next);
      const offTok = readRegularToken(pdfBytes, offPos);
      if (offTok && /^\+?\d+$/.test(offTok.token)) {
        const xrefOffset = Number(offTok.token);
        if (Number.isSafeInteger(xrefOffset) && xrefOffset >= 0) {
          startxrefs.push({ xrefOffset, afterOffsetPos: offTok.next });
        }
        pos = offTok.next;
        continue;
      }
    }
    pos = tok.next;
  }

  if (startxrefs.length === 0) {
    return {
      revisionCount: 0,
      chainValid: false,
      markers,
    };
  }

  const terminal = startxrefs[startxrefs.length - 1];
  let chainValid = hasTrailingEofComment(pdfBytes, terminal.afterOffsetPos);
  const visited = new Set<number>();
  let chainCount = 0;
  let currentOffset: number | null = terminal.xrefOffset;

  while (currentOffset !== null && chainCount < 1024) {
    if (currentOffset < 0 || currentOffset >= len || visited.has(currentOffset)) {
      chainValid = false;
      break;
    }
    visited.add(currentOffset);
    const parsed = parseXrefSectionAt(pdfBytes, currentOffset);
    if (!parsed.valid) {
      chainValid = false;
      break;
    }
    chainCount++;
    currentOffset = parsed.prevOffset;
  }
  if (chainCount >= 1024) {
    chainValid = false;
  }

  const revisionCount = Math.max(chainCount, startxrefs.length, topLevelEofCount);
  return {
    revisionCount,
    chainValid,
    markers,
  };
}

async function scanRawAndDecompressedStreams(
  pdfBytes: Uint8Array,
  ascii: string,
  options: PdfRedactionVerifyOptions
): Promise<{
  hasXmpInStreams: boolean;
  decompressedStreamsScanned: number;
  skippedStreams: number;
  budgetExceeded: boolean;
  rawStreamLeakCount: number;
  rawStreamFindings: PdfRedactionFinding[];
  rawStreamSnippets: string[];
  streamSpans: Array<{ start: number; end: number }>;
  objStmMarkers: StructuralMarkers;
}> {
  const matchers = compileForbiddenMatchers(options.forbiddenStrings);
  const maxStreamBytes = options.maxStreamDecompressBytes ?? DEFAULT_MAX_STREAM_BYTES;
  const maxTotalBytes = options.maxTotalDecompressBytes ?? DEFAULT_MAX_TOTAL_BYTES;
  const maxStreams = options.maxStreams ?? DEFAULT_MAX_STREAMS;
  const includeSamples = options.includeSamples === true;

  let hasXmpInStreams = XMP_SIGNATURE_RE.test(ascii);
  let decompressedStreamsScanned = 0;
  let skippedStreams = 0;
  let budgetExceeded = false;
  let rawStreamLeakCount = 0;
  const rawStreamFindings: PdfRedactionFinding[] = [];
  const rawStreamSnippets: string[] = [];
  const objStmMarkers = createStructuralMarkers();
  const seenLeakKeys = new Set<string>();

  if (hasXmpInStreams) {
    rawStreamFindings.push({ type: 'xmp-stream', detail: 'raw-pdf' });
  }

  const recordLeak = (key: string, detail: string, sampleSnippet: string) => {
    if (seenLeakKeys.has(key)) return;
    seenLeakKeys.add(key);
    rawStreamLeakCount++;
    rawStreamFindings.push({ type: 'forbidden-string-match', detail });
    if (includeSamples && rawStreamSnippets.length < 10) {
      rawStreamSnippets.push(sampleSnippet.slice(0, 80));
    }
  };

  const recordStreamTextOpLeak = (idx: number) => {
    const key = `textop:${idx}`;
    if (seenLeakKeys.has(key)) return;
    seenLeakKeys.add(key);
    rawStreamLeakCount++;
    rawStreamFindings.push({ type: 'stream-text-operator', detail: `stream#${idx + 1}` });
    if (includeSamples && rawStreamSnippets.length < 10) {
      rawStreamSnippets.push(`stream#${idx + 1}: text-drawing operator detected`);
    }
  };

  const recordSkipped = (idx: number, detail: string) => {
    skippedStreams++;
    rawStreamFindings.push({ type: 'skipped-stream', detail: `stream#${idx + 1}:${detail}` });
    if (includeSamples && rawStreamSnippets.length < 10) {
      rawStreamSnippets.push(`stream#${idx + 1}: uninspected stream (${detail})`.slice(0, 80));
    }
  };

  const zlib = await loadOptionalNodeZlib();
  const decoder = new TextDecoder('latin1');
  const blocks = extractRawStreamBlocks(pdfBytes);
  const streamSpans = blocks.map((b) => ({ start: b.dataStart, end: b.dataEnd }));
  let totalDecompressed = 0;

  if (matchers.length > 0) {
    const asciiLower = ascii.toLowerCase();
    const rawHits = matchForbiddenMatchersInBytes(pdfBytes, matchers, asciiLower, true, streamSpans);
    for (const i of rawHits) {
      recordLeak(`raw:${i}`, 'raw-pdf', `raw-pdf: matched "${matchers[i].raw}"`);
    }
  }

  if (blocks.length > maxStreams) {
    budgetExceeded = true;
    skippedStreams += blocks.length - maxStreams;
    rawStreamFindings.push({ type: 'decompression-budget-exceeded', detail: 'max-streams' });
  }

  const limit = Math.min(blocks.length, maxStreams);
  for (let idx = 0; idx < limit; idx++) {
    const block = blocks[idx];

    // Unfiltered plain stream with unambiguously resolved dict & boundaries: raw bytes scanned above,
    // plus structural /ObjStm scan, orphan text-drawing operator scan, and escaped-literal scan for non-image streams.
    if (
      block.dictFound &&
      !block.unresolvableFilter &&
      !block.unresolvableBoundary &&
      block.filters.length === 0
    ) {
      if (block.isObjStm) {
        mergeStructuralMarkers(objStmMarkers, scanStructuralMarkersInSlice(block.slice));
      } else if (hasPdfTextDrawingOperators(block.slice, block.isImageStream)) {
        recordStreamTextOpLeak(idx);
      }
      if (matchers.length > 0 && !block.isImageStream) {
        const remainingMatchers: CompiledForbiddenMatcher[] = [];
        const remainingMap: number[] = [];
        for (let i = 0; i < matchers.length; i++) {
          if (!seenLeakKeys.has(`raw:${i}`)) {
            remainingMatchers.push(matchers[i]);
            remainingMap.push(i);
          }
        }
        if (remainingMatchers.length > 0) {
          const unescaped = extractUnescapedLiteralStringBytes(block.slice);
          if (unescaped) {
            const hits = matchForbiddenMatchersInBytes(unescaped, remainingMatchers, undefined, false);
            for (const localIdx of hits) {
              const origIdx = remainingMap[localIdx];
              recordLeak(
                `stream:${idx}:${origIdx}`,
                `stream#${idx + 1}`,
                `stream#${idx + 1}: matched "${matchers[origIdx].raw}"`
              );
            }
          }
        }
      }
      continue;
    }

    // Pure raster image pixel codec on an Image XObject (e.g. rasterized JPEG page): raw bytes scanned above.
    if (
      block.dictFound &&
      !block.unresolvableFilter &&
      !block.unresolvableBoundary &&
      block.isImageStream &&
      block.filters.length === 1 &&
      IMAGE_CODEC_FILTERS.has(block.filters[0])
    ) {
      continue;
    }

    if (block.unresolvableFilter) {
      recordSkipped(idx, 'unresolvable /Filter');
      continue;
    }

    const mustFailClosed = !block.dictFound || block.unresolvableBoundary;

    if (
      block.filters.length === 0 &&
      !block.isObjStm &&
      hasPdfTextDrawingOperators(block.slice, block.isImageStream)
    ) {
      recordStreamTextOpLeak(idx);
    }

    const remaining = Math.min(maxStreamBytes, maxTotalBytes - totalDecompressed);
    if (remaining <= 0) {
      budgetExceeded = true;
      recordSkipped(idx, 'decompression budget exceeded');
      break;
    }

    let stepRes: DecodeStepResult = { data: null, budgetExceeded: false };
    const filters = block.filters;
    if (filters.length === 1 && filters[0] === 'FlateDecode') {
      stepRes = inflateZlibBounded(zlib, block.slice, remaining);
    } else if (filters.length === 1 && filters[0] === 'ASCIIHexDecode') {
      stepRes = decodeAsciiHex(block.slice, remaining);
    } else if (filters.length === 1 && filters[0] === 'ASCII85Decode') {
      stepRes = decodeAscii85(block.slice, remaining);
    } else if (
      filters.length === 2 &&
      filters[0] === 'ASCIIHexDecode' &&
      filters[1] === 'FlateDecode'
    ) {
      const hexRes = decodeAsciiHex(block.slice, remaining);
      if (hexRes.budgetExceeded) {
        stepRes = hexRes;
      } else if (hexRes.data) {
        stepRes = inflateZlibBounded(zlib, hexRes.data, remaining);
      }
    } else if (
      filters.length === 2 &&
      filters[0] === 'ASCII85Decode' &&
      filters[1] === 'FlateDecode'
    ) {
      const a85Res = decodeAscii85(block.slice, remaining);
      if (a85Res.budgetExceeded) {
        stepRes = a85Res;
      } else if (a85Res.data) {
        stepRes = inflateZlibBounded(zlib, a85Res.data, remaining);
      }
    } else if (!block.dictFound) {
      stepRes = inflateZlibBounded(zlib, block.slice, remaining);
    }

    if (stepRes.budgetExceeded) {
      budgetExceeded = true;
      recordSkipped(idx, 'decompression budget exceeded');
      break;
    }

    const decoded = stepRes.data;
    if (decoded === null) {
      const safeFiltersLabel = filters.every((f) => KNOWN_PDF_FILTER_NAMES.has(f))
        ? filters.join(' -> ')
        : 'unsupported-filter';
      const label = !block.dictFound
        ? 'missing stream dictionary'
        : block.unresolvableBoundary
          ? 'ambiguous stream boundaries'
          : filters.length > 0
            ? includeSamples
              ? filters.join(' -> ')
              : safeFiltersLabel
            : 'unknown filter';
      recordSkipped(idx, label);
      continue;
    }

    decompressedStreamsScanned++;
    totalDecompressed += decoded.byteLength;

    if (block.isObjStm) {
      mergeStructuralMarkers(objStmMarkers, scanStructuralMarkersInSlice(decoded));
    } else if (hasPdfTextDrawingOperators(decoded, block.isImageStream)) {
      recordStreamTextOpLeak(idx);
    }

    const text = decoder.decode(decoded);
    if (!hasXmpInStreams && XMP_SIGNATURE_RE.test(text)) {
      hasXmpInStreams = true;
      rawStreamFindings.push({ type: 'xmp-stream', detail: `stream#${idx + 1}` });
      if (includeSamples && rawStreamSnippets.length < 10) {
        rawStreamSnippets.push(`stream#${idx + 1}: compressed XMP/XML metadata stream`);
      }
    }
    if (matchers.length > 0) {
      const hits = matchForbiddenMatchersInBytes(decoded, matchers, text.toLowerCase());
      for (const i of hits) {
        recordLeak(
          `stream:${idx}:${i}`,
          `stream#${idx + 1}`,
          `stream#${idx + 1}: matched "${matchers[i].raw}"`
        );
      }
    }

    if (mustFailClosed) {
      recordSkipped(
        idx,
        !block.dictFound ? 'missing stream dictionary' : 'ambiguous stream boundaries'
      );
    }
  }

  return {
    hasXmpInStreams,
    decompressedStreamsScanned,
    skippedStreams,
    budgetExceeded,
    rawStreamLeakCount,
    rawStreamFindings,
    rawStreamSnippets,
    streamSpans,
    objStmMarkers,
  };
}

async function runPdfCheck<T>(
  checkName: string,
  fn: () => Promise<T>,
  failedChecks: string[]
): Promise<{ ok: true; value: T } | { ok: false }> {
  try {
    const value = await fn();
    return { ok: true, value };
  } catch {
    failedChecks.push(checkName);
    return { ok: false };
  }
}

export async function verifyRedactedPdfBytes(
  pdfBytes: Uint8Array,
  options: PdfRedactionVerifyOptions = {}
): Promise<PdfRedactionVerificationReport> {
  const includeSamples = options.includeSamples === true;
  const ascii = new TextDecoder('latin1').decode(pdfBytes);
  const streamAudit = await scanRawAndDecompressedStreams(pdfBytes, ascii, options);
  const structureAudit = scanPdfStructureAndRevisions(pdfBytes, streamAudit.streamSpans);

  const incrementalEofCount = structureAudit.revisionCount;
  const hasXmpMetadataStream = streamAudit.hasXmpInStreams;
  const decompressedStreamsScanned = streamAudit.decompressedStreamsScanned;
  const skippedStreams = streamAudit.skippedStreams;
  const budgetExceeded = streamAudit.budgetExceeded;
  const rawStreamLeakCount = streamAudit.rawStreamLeakCount;

  const failedChecks: string[] = [];
  const findings: PdfRedactionFinding[] = [...streamAudit.rawStreamFindings];
  const sampleLeakedSnippets: string[] = [];
  const pushSample = (snippet: string) => {
    if (includeSamples && sampleLeakedSnippets.length < 10) {
      sampleLeakedSnippets.push(snippet.slice(0, 80));
    }
  };
  for (const s of streamAudit.rawStreamSnippets) pushSample(s);

  const allMarkers = createStructuralMarkers();
  mergeStructuralMarkers(allMarkers, structureAudit.markers);
  mergeStructuralMarkers(allMarkers, streamAudit.objStmMarkers);

  let structuralAttachmentCount = 0;
  for (const marker of allMarkers.attachmentMarkers) {
    structuralAttachmentCount++;
    findings.push({ type: 'structural-attachment', detail: marker });
    pushSample(`structural-attachment: ${marker}`);
  }

  let structuralAnnotCount = 0;
  for (const marker of allMarkers.annotMarkers) {
    structuralAnnotCount++;
    findings.push({ type: 'structural-annots', detail: marker });
    pushSample(`structural-annots: ${marker}`);
  }

  let structuralThumbnailCount = 0;
  for (const marker of allMarkers.thumbnailMarkers) {
    structuralThumbnailCount++;
    findings.push({ type: 'structural-thumbnail', detail: marker });
    pushSample(`structural-thumbnail: ${marker}`);
  }

  let structuralActionCount = 0;
  for (const marker of allMarkers.actionMarkers) {
    structuralActionCount++;
    findings.push({ type: 'structural-action', detail: marker });
    pushSample(`structural-action: ${marker}`);
  }

  let structuralMetadataCount = 0;
  for (const marker of allMarkers.metadataMarkers) {
    structuralMetadataCount++;
    findings.push({ type: 'structural-metadata', detail: marker });
    pushSample(`structural-metadata: ${marker}`);
  }

  let structuralStructTextCount = 0;
  for (const marker of allMarkers.structTextMarkers) {
    structuralStructTextCount++;
    findings.push({ type: 'struct-elem-text', detail: marker });
    pushSample(`struct-elem-text: ${marker}`);
  }

  let structuralOutlineCount = 0;
  if (allMarkers.sawOutlinesKey && allMarkers.sawOutlineFirst) {
    structuralOutlineCount = 1;
    findings.push({ type: 'structural-outline', detail: '/Outlines' });
    pushSample('structural-outline: /Outlines');
  }

  const hasEncryptMarker = allMarkers.hasEncryptMarker;
  if (hasEncryptMarker) {
    failedChecks.push('encrypted-pdf');
    findings.push({ type: 'encrypted-pdf', detail: '/Encrypt' });
    pushSample('encrypted-pdf: /Encrypt dictionary present');
  }

  if (incrementalEofCount > 1) {
    findings.push({ type: 'incremental-revision', detail: `revisions:${incrementalEofCount}` });
  } else if (incrementalEofCount === 0 || !structureAudit.chainValid) {
    failedChecks.push('xref-chain');
    findings.push({ type: 'xref-chain-invalid' });
  }

  const prePdfjsAnnotTotal = structuralAnnotCount + structuralActionCount;
  const prePdfjsMetadataTotal = structuralThumbnailCount + structuralMetadataCount;
  const hasPrePdfjsLeaks =
    rawStreamLeakCount > 0 ||
    hasXmpMetadataStream ||
    structuralAttachmentCount > 0 ||
    prePdfjsAnnotTotal > 0 ||
    prePdfjsMetadataTotal > 0 ||
    structuralStructTextCount > 0 ||
    structuralOutlineCount > 0 ||
    incrementalEofCount > 1;

  // Enforce decompression / stream resource cap BEFORE invoking PDF.js so an adversarial
  // decompression bomb or uninspectable stream never reaches unbounded PDF.js extraction.
  if (budgetExceeded) {
    failedChecks.push('decompression-budget-exceeded');
    return {
      ok: false,
      pageCount: 0,
      extractedTextItemCount: structuralStructTextCount > 0 ? structuralStructTextCount : -1,
      annotationLeakCount: prePdfjsAnnotTotal > 0 ? prePdfjsAnnotTotal : -1,
      metadataLeakCount: prePdfjsMetadataTotal > 0 ? prePdfjsMetadataTotal : -1,
      outlineLeakCount: structuralOutlineCount > 0 ? structuralOutlineCount : -1,
      attachmentLeakCount: structuralAttachmentCount,
      rawStreamLeakCount,
      decompressedStreamsScanned,
      skippedStreams,
      budgetExceeded: true,
      failedChecks,
      findings,
      sampleLeakedSnippets,
      incrementalEofCount,
      hasXmpMetadataStream,
      verdict: 'inconclusive',
    };
  }

  if (skippedStreams > 0 || hasEncryptMarker) {
    return {
      ok: false,
      pageCount: 0,
      extractedTextItemCount: structuralStructTextCount > 0 ? structuralStructTextCount : -1,
      annotationLeakCount: prePdfjsAnnotTotal > 0 ? prePdfjsAnnotTotal : -1,
      metadataLeakCount: prePdfjsMetadataTotal > 0 ? prePdfjsMetadataTotal : -1,
      outlineLeakCount: structuralOutlineCount > 0 ? structuralOutlineCount : -1,
      attachmentLeakCount: structuralAttachmentCount,
      rawStreamLeakCount,
      decompressedStreamsScanned,
      skippedStreams,
      budgetExceeded: false,
      failedChecks,
      findings,
      sampleLeakedSnippets,
      incrementalEofCount,
      hasXmpMetadataStream,
      verdict: hasPrePdfjsLeaks
        ? 'leaks-detected'
        : hasEncryptMarker
          ? 'inconclusive'
          : 'unverified-skipped-streams',
    };
  }

  try {
    const pdfjs = await import('pdfjs-dist/legacy/build/pdf.mjs');
    // Always copy into a plain Uint8Array (not Buffer.prototype.slice(), which returns a Node Buffer
    // that PDF.js rejects) so Node Buffer inputs verify identically to plain Uint8Array.
    const plainBytes = new Uint8Array(pdfBytes);
    const doc = await pdfjs.getDocument({
      data: plainBytes,
      useSystemFonts: true,
      isEvalSupported: false,
      stopAtErrors: true,
      verbosity: 0,
    }).promise;

    let extractedTextItemCount = 0;
    let annotationLeakCount = 0;
    let metadataLeakCount = 0;
    let outlineLeakCount = 0;
    let attachmentLeakCount = structuralAttachmentCount;

    try {
      for (let p = 1; p <= doc.numPages; p++) {
        const pageRes = await runPdfCheck(`p${p}.getPage`, () => doc.getPage(p), failedChecks);
        if (!pageRes.ok) continue;
        const page = pageRes.value;
        try {
          const tcRes = await runPdfCheck(
            `p${p}.textContent`,
            () => page.getTextContent(),
            failedChecks
          );
          if (tcRes.ok) {
            let pageTextItems = 0;
            for (const item of tcRes.value.items) {
              const str = 'str' in item ? String(item.str || '').trim() : '';
              if (str) {
                extractedTextItemCount++;
                pageTextItems++;
                pushSample(`p${p}: ${str}`);
              }
            }
            if (pageTextItems > 0) {
              findings.push({ type: 'extracted-text', page: p, detail: `count:${pageTextItems}` });
            }
          }

          const structRes = await runPdfCheck(
            `p${p}.structTree`,
            () => page.getStructTree(),
            failedChecks
          );
          if (structRes.ok) {
            let pageStructItems = 0;
            let structDepthExceeded = false;
            collectStructTreeText(
              structRes.value,
              p,
              new Set(),
              (snippet) => {
                extractedTextItemCount++;
                pageStructItems++;
                pushSample(snippet);
              },
              () => {
                structDepthExceeded = true;
              }
            );
            if (structDepthExceeded) {
              failedChecks.push(`p${p}.structTree.maxDepth`);
              findings.push({
                type: 'struct-tree-depth-exceeded',
                page: p,
                detail: `maxDepth:${MAX_TREE_RECURSION_DEPTH}`,
              });
            }
            if (pageStructItems > 0) {
              findings.push({ type: 'struct-tree-text', page: p, detail: `count:${pageStructItems}` });
            }
          }

          const annotsRes = await runPdfCheck(
            `p${p}.annotations`,
            () => page.getAnnotations({ intent: 'any' }),
            failedChecks
          );
          if (annotsRes.ok && Array.isArray(annotsRes.value)) {
            for (const a of annotsRes.value as Array<Record<string, unknown>>) {
              const rawSubtype =
                typeof a.subtype === 'string' && a.subtype.trim() ? a.subtype.trim() : 'unknown';
              const safeSubtype = STANDARD_ANNOT_SUBTYPES.has(rawSubtype) ? rawSubtype : 'other';
              const candidates: string[] = [];
              for (const key of ANNOT_TEXT_KEYS) {
                if (key in a) extractStringValues(a[key], candidates);
              }
              annotationLeakCount++;
              findings.push({
                type: 'annotation',
                page: p,
                detail: includeSamples ? rawSubtype : safeSubtype,
              });
              if (candidates.length > 0) {
                pushSample(`p${p} annot (${rawSubtype}): ${candidates[0]}`);
              } else {
                pushSample(`p${p} annot (${rawSubtype})`);
              }

              const fileObj = a.file as { filename?: unknown } | undefined;
              if (fileObj != null || rawSubtype === 'FileAttachment') {
                attachmentLeakCount++;
                findings.push({ type: 'file-attachment-annotation', page: p });
                const fname =
                  fileObj && typeof fileObj.filename === 'string' && fileObj.filename.trim()
                    ? fileObj.filename.trim()
                    : 'unnamed';
                pushSample(`p${p} file-annot: ${fname}`);
              }
            }
          }

          const pageJsRes = await runPdfCheck(
            `p${p}.jsActions`,
            () => page.getJSActions(),
            failedChecks
          );
          if (pageJsRes.ok && pageJsRes.value && typeof pageJsRes.value === 'object') {
            for (const [actionKey, scripts] of Object.entries(
              pageJsRes.value as Record<string, unknown>
            )) {
              const vals: string[] = [];
              extractStringValues(scripts, vals);
              for (const val of vals) {
                annotationLeakCount++;
                findings.push(
                  includeSamples
                    ? { type: 'page-js-action', page: p, detail: actionKey }
                    : { type: 'page-js-action', page: p }
                );
                pushSample(`p${p} js.${actionKey}: ${val}`);
              }
            }
          }
        } finally {
          page.cleanup();
        }
      }

      const metaRes = await runPdfCheck('metadata', () => doc.getMetadata(), failedChecks);
      if (metaRes.ok) {
        const meta = metaRes.value;
        if (meta?.info && typeof meta.info === 'object') {
          const info = meta.info as Record<string, unknown>;
          for (const key of [
            'Title',
            'Author',
            'Subject',
            'Keywords',
            'Creator',
            'Producer',
            'CreationDate',
            'ModDate',
          ]) {
            const val = typeof info[key] === 'string' ? info[key].trim() : '';
            if (val) {
              metadataLeakCount++;
              findings.push({ type: 'metadata-info', detail: key });
              pushSample(`info.${key}: ${val}`);
            }
          }
          if (info.Custom && typeof info.Custom === 'object') {
            for (const [k, rawVal] of Object.entries(info.Custom as Record<string, unknown>)) {
              const val =
                typeof rawVal === 'string'
                  ? rawVal.trim()
                  : rawVal != null
                    ? String(rawVal).trim()
                    : '';
              if (val) {
                metadataLeakCount++;
                findings.push({ type: 'metadata-custom' });
                pushSample(`info.Custom.${k}: ${val}`);
              }
            }
          }
          if (info.IsXFAPresent === true && !doc.isPureXfa) {
            annotationLeakCount++;
            findings.push({ type: 'xfa-form', detail: 'hybrid' });
            pushSample('xfa: hybrid XFA form present');
          }
        }
        if (meta?.metadata) {
          const allXmp = meta.metadata.getAll();
          for (const [k, v] of Object.entries(allXmp)) {
            if (String(v || '').trim()) {
              metadataLeakCount++;
              findings.push({ type: 'metadata-xmp' });
              pushSample(`xmp.${k}: ${String(v).trim()}`);
            }
          }
        }
      }

      if (doc.isPureXfa) {
        annotationLeakCount++;
        findings.push({ type: 'xfa-form', detail: 'pure' });
        pushSample('xfa: pure XFA form present');
      }

      const fieldRes = await runPdfCheck('fieldObjects', () => doc.getFieldObjects(), failedChecks);
      if (fieldRes.ok && fieldRes.value && typeof fieldRes.value === 'object') {
        for (const [fieldName, entries] of Object.entries(fieldRes.value)) {
          const vals: string[] = [];
          extractStringValues(entries, vals);
          const trimmedName = fieldName.trim();
          if (vals.length > 0 || trimmedName) {
            annotationLeakCount++;
            findings.push({ type: 'form-field' });
            pushSample(`field.${trimmedName || 'unnamed'}: ${vals[0] || trimmedName}`);
          }
        }
      }

      const jsRes = await runPdfCheck('jsActions', () => doc.getJSActions(), failedChecks);
      if (jsRes.ok && jsRes.value && typeof jsRes.value === 'object') {
        for (const [actionKey, scripts] of Object.entries(jsRes.value as Record<string, unknown>)) {
          const vals: string[] = [];
          extractStringValues(scripts, vals);
          if (vals.length > 0) {
            annotationLeakCount++;
            findings.push(
              includeSamples ? { type: 'js-action', detail: actionKey } : { type: 'js-action' }
            );
            pushSample(`js.${actionKey}: ${vals[0]}`);
          }
        }
      }

      const pageLabelsRes = await runPdfCheck('pageLabels', () => doc.getPageLabels(), failedChecks);
      if (pageLabelsRes.ok && Array.isArray(pageLabelsRes.value)) {
        for (const label of pageLabelsRes.value) {
          const trimmed = typeof label === 'string' ? label.trim() : '';
          if (trimmed) {
            metadataLeakCount++;
            findings.push({ type: 'page-label' });
            pushSample(`pageLabel: ${trimmed}`);
          }
        }
      }

      const ocRes = await runPdfCheck(
        'optionalContentConfig',
        () => doc.getOptionalContentConfig({ intent: 'any' }),
        failedChecks
      );
      if (ocRes.ok && ocRes.value) {
        const ocConfig = ocRes.value;
        const groups = ocConfig.getGroups?.() as
          | Record<string, { name?: unknown } | undefined>
          | null
          | undefined;
        let sawGroup = false;
        if (groups && typeof groups === 'object') {
          for (const [id, group] of Object.entries(groups)) {
            sawGroup = true;
            const name = typeof group?.name === 'string' ? group.name.trim() : '';
            metadataLeakCount++;
            findings.push({ type: 'optional-content-group' });
            pushSample(name ? `ocg.${id}: ${name}` : `ocg.${id}`);
          }
        }
        const ocName = typeof ocConfig.name === 'string' ? ocConfig.name.trim() : '';
        const ocCreator = typeof ocConfig.creator === 'string' ? ocConfig.creator.trim() : '';
        if (ocName) {
          metadataLeakCount++;
          findings.push({ type: 'optional-content-config' });
          pushSample(`ocg.config: ${ocName}`);
        }
        if (ocCreator) {
          metadataLeakCount++;
          findings.push({ type: 'optional-content-creator' });
          pushSample(`ocg.creator: ${ocCreator}`);
        }
        if (!sawGroup && !ocName && !ocCreator) {
          const order = ocConfig.getOrder?.();
          if (Array.isArray(order) && order.length > 0) {
            metadataLeakCount++;
            findings.push({ type: 'optional-content-order' });
            pushSample('ocg.order: optional content layers present');
          }
        }
      }

      const outlineRes = await runPdfCheck('outline', () => doc.getOutline(), failedChecks);
      if (outlineRes.ok) {
        const outlineResult: OutlineCollectionResult = {
          count: 0,
          samples: [],
          depthExceeded: false,
        };
        collectOutlineTitles(outlineRes.value, outlineResult);
        outlineLeakCount = outlineResult.count;
        if (outlineLeakCount > 0) {
          findings.push({ type: 'outline', detail: `count:${outlineLeakCount}` });
        }
        if (outlineResult.depthExceeded) {
          failedChecks.push('outline.maxDepth');
          findings.push({
            type: 'outline-depth-exceeded',
            detail: `maxDepth:${MAX_TREE_RECURSION_DEPTH}`,
          });
        }
        for (const title of outlineResult.samples) pushSample(`outline: ${title}`);
      }

      const attachRes = await runPdfCheck('attachments', () => doc.getAttachments(), failedChecks);
      if (attachRes.ok && attachRes.value && typeof attachRes.value === 'object') {
        for (const name of Object.keys(attachRes.value)) {
          attachmentLeakCount++;
          findings.push({ type: 'attachment' });
          pushSample(`attachment: ${name}`);
        }
      }

      extractedTextItemCount += structuralStructTextCount;
      annotationLeakCount = Math.max(annotationLeakCount, structuralAnnotCount) + structuralActionCount;
      metadataLeakCount += prePdfjsMetadataTotal;
      if (structuralOutlineCount > outlineLeakCount) {
        outlineLeakCount = structuralOutlineCount;
      }

      const pageCount = doc.numPages;
      const hasLeaks =
        extractedTextItemCount > 0 ||
        annotationLeakCount > 0 ||
        metadataLeakCount > 0 ||
        outlineLeakCount > 0 ||
        attachmentLeakCount > 0 ||
        rawStreamLeakCount > 0 ||
        incrementalEofCount > 1 ||
        hasXmpMetadataStream;
      const ok =
        pageCount > 0 &&
        !hasLeaks &&
        skippedStreams === 0 &&
        !budgetExceeded &&
        failedChecks.length === 0 &&
        incrementalEofCount === 1;
      const verdict: PdfRedactionVerificationReport['verdict'] = ok
        ? 'verified-zero-text'
        : hasLeaks
          ? 'leaks-detected'
          : failedChecks.length > 0 || budgetExceeded
            ? 'inconclusive'
            : skippedStreams > 0
              ? 'unverified-skipped-streams'
              : 'inconclusive';

      return {
        ok,
        pageCount,
        extractedTextItemCount,
        annotationLeakCount,
        metadataLeakCount,
        outlineLeakCount,
        attachmentLeakCount,
        rawStreamLeakCount,
        decompressedStreamsScanned,
        skippedStreams,
        budgetExceeded: false,
        failedChecks,
        findings,
        sampleLeakedSnippets,
        incrementalEofCount,
        hasXmpMetadataStream,
        verdict,
      };
    } finally {
      await doc.destroy();
    }
  } catch {
    failedChecks.push('document.parse');
    return {
      ok: false,
      pageCount: 0,
      extractedTextItemCount: structuralStructTextCount > 0 ? structuralStructTextCount : -1,
      annotationLeakCount: prePdfjsAnnotTotal > 0 ? prePdfjsAnnotTotal : -1,
      metadataLeakCount: prePdfjsMetadataTotal > 0 ? prePdfjsMetadataTotal : -1,
      outlineLeakCount: structuralOutlineCount > 0 ? structuralOutlineCount : -1,
      attachmentLeakCount: structuralAttachmentCount,
      rawStreamLeakCount,
      decompressedStreamsScanned,
      skippedStreams,
      budgetExceeded: false,
      failedChecks,
      findings,
      sampleLeakedSnippets,
      incrementalEofCount,
      hasXmpMetadataStream,
      verdict: 'inconclusive',
    };
  }
}
