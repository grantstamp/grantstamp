// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Grantstamp Authors
// Grantstamp in-browser fingerprinting: SHA-256, the strings layer, the prose layer
// of plain text (0.7.5) and embedded markers, computed exactly like the Python
// reference (grantstamp/fingerprint). The file never leaves the browser; only these
// digests are sent.
// Works in browsers and in Node 18+ (globalThis.crypto.subtle).

const ASCII_RUN = /[\x20-\x7e]{6,}/g;
const UTF16_RUN = /(?:[\x20-\x7e]\x00){6,}/g;
const LITERAL = /"((?:[^"\\]|\\.){4,})"/g;
const ESCAPE = /\\(?:x[0-9A-Fa-f]{1,4}|u[0-9A-Fa-f]{4}|[0-7]{1,3}|.)/;
const MARKER = /GRANTSTAMP:1:(stamp_[0-9a-hjkmnp-tv-z]{16})/g;
const MARKER16 = new RegExp(
  Array.from("GRANTSTAMP:1:").map((c) => c.replace(/[.*+?^${}()|[\]\\]/g, "\\$&") + "\\x00").join("") +
  "((?:[0-9a-z_]\\x00){22})", "g");  // "stamp_" + 16 id characters
const ID_RE = /^stamp_[0-9a-hjkmnp-tv-z]{16}$/;
const SYMBOL = /^[A-Za-z_][A-Za-z0-9_.:$@]*$/;
const MAX_LEN = 256;
const QUERY_CAP = 65536;
const STRING_DOMAIN = "dm/str/v1";
// The prose layer (grantstamp/fingerprint/prose.py): letters and digits of plain text, k-grams of PROSE_K bytes,
// the leftmost smallest of every PROSE_W in a row by the chunking layer's rolling hash.
const PROSE_DOMAIN = "dm/prose/v1";
export const PROSE_K = 32;
export const PROSE_W = 32;
const PROSE_MAX_BYTES = 8 * 1024 * 1024;
const PROSE_MAX_STREAM = 8 * 1024 * 1024;   // bytes of letters and digits that count
const BUZ_P = 0x9e3779b1;
const MARKUP_EXTENSIONS = new Set([".html", ".htm", ".xhtml", ".xht", ".xml", ".svg", ".rss", ".atom", ".opf", ".ncx",
  ".xsl", ".xslt"]);
const LEAD = /^[\t\n\f\r \ufeff]*</;
const CDATA = /<!\[CDATA\[|\]\]>/g;
const TAG = /<[^<>]*>/g;
const SPACE = "\t\n\f\r ";
const REF = /&(?:#([0-9]{1,7})|#[xX]([0-9a-fA-F]{1,6})|([A-Za-z][A-Za-z0-9]{1,31}));/g;
const NOT_KEPT = /[^\p{L}\p{N}]+/gu;
const FILLERS = /[\u115f\u1160\u3164\uffa0]/g;   // Hangul fillers: letters that show nothing
// the named character references of HTML 4, as Python's html.entities.name2codepoint holds them, and XML's apos
const ENTITIES = new Map((
  "AElig:198,Aacute:193,Acirc:194,Agrave:192,Alpha:913,Aring:197,Atilde:195,Auml:196,Beta:914,Ccedil:199,Chi:935," +
  "Dagger:8225,Delta:916,ETH:208,Eacute:201,Ecirc:202,Egrave:200,Epsilon:917,Eta:919,Euml:203,Gamma:915,Iacute:205," +
  "Icirc:206,Igrave:204,Iota:921,Iuml:207,Kappa:922,Lambda:923,Mu:924,Ntilde:209,Nu:925,OElig:338,Oacute:211,Ocirc:212," +
  "Ograve:210,Omega:937,Omicron:927,Oslash:216,Otilde:213,Ouml:214,Phi:934,Pi:928,Prime:8243,Psi:936,Rho:929," +
  "Scaron:352,Sigma:931,THORN:222,Tau:932,Theta:920,Uacute:218,Ucirc:219,Ugrave:217,Upsilon:933,Uuml:220,Xi:926," +
  "Yacute:221,Yuml:376,Zeta:918,aacute:225,acirc:226,acute:180,aelig:230,agrave:224,alefsym:8501,alpha:945,amp:38," +
  "and:8743,ang:8736,aring:229,asymp:8776,atilde:227,auml:228,bdquo:8222,beta:946,brvbar:166,bull:8226,cap:8745," +
  "ccedil:231,cedil:184,cent:162,chi:967,circ:710,clubs:9827,cong:8773,copy:169,crarr:8629,cup:8746,curren:164," +
  "dArr:8659,dagger:8224,darr:8595,deg:176,delta:948,diams:9830,divide:247,eacute:233,ecirc:234,egrave:232,empty:8709," +
  "emsp:8195,ensp:8194,epsilon:949,equiv:8801,eta:951,eth:240,euml:235,euro:8364,exist:8707,fnof:402,forall:8704," +
  "frac12:189,frac14:188,frac34:190,frasl:8260,gamma:947,ge:8805,gt:62,hArr:8660,harr:8596,hearts:9829,hellip:8230," +
  "iacute:237,icirc:238,iexcl:161,igrave:236,image:8465,infin:8734,int:8747,iota:953,iquest:191,isin:8712,iuml:239," +
  "kappa:954,lArr:8656,lambda:955,lang:9001,laquo:171,larr:8592,lceil:8968,ldquo:8220,le:8804,lfloor:8970,lowast:8727," +
  "loz:9674,lrm:8206,lsaquo:8249,lsquo:8216,lt:60,macr:175,mdash:8212,micro:181,middot:183,minus:8722,mu:956," +
  "nabla:8711,nbsp:160,ndash:8211,ne:8800,ni:8715,not:172,notin:8713,nsub:8836,ntilde:241,nu:957,oacute:243,ocirc:244," +
  "oelig:339,ograve:242,oline:8254,omega:969,omicron:959,oplus:8853,or:8744,ordf:170,ordm:186,oslash:248,otilde:245," +
  "otimes:8855,ouml:246,para:182,part:8706,permil:8240,perp:8869,phi:966,pi:960,piv:982,plusmn:177,pound:163," +
  "prime:8242,prod:8719,prop:8733,psi:968,quot:34,rArr:8658,radic:8730,rang:9002,raquo:187,rarr:8594,rceil:8969," +
  "rdquo:8221,real:8476,reg:174,rfloor:8971,rho:961,rlm:8207,rsaquo:8250,rsquo:8217,sbquo:8218,scaron:353,sdot:8901," +
  "sect:167,shy:173,sigma:963,sigmaf:962,sim:8764,spades:9824,sub:8834,sube:8838,sum:8721,sup:8835,sup1:185,sup2:178," +
  "sup3:179,supe:8839,szlig:223,tau:964,there4:8756,theta:952,thetasym:977,thinsp:8201,thorn:254,tilde:732,times:215," +
  "trade:8482,uArr:8657,uacute:250,uarr:8593,ucirc:251,ugrave:249,uml:168,upsih:978,upsilon:965,uuml:252,weierp:8472," +
  "xi:958,yacute:253,yen:165,yuml:255,zeta:950,zwj:8205,zwnj:8204,")
  .split(",").filter(Boolean).map((x) => { const [k, v] = x.split(":"); return [k, Number(v)]; }).concat([["apos", 39]]));

export const CODE_EXTENSIONS = new Set([
  ".c", ".h", ".cc", ".cpp", ".cxx", ".hpp", ".hh", ".hxx", ".inl", ".m", ".mm",
  ".cs", ".java", ".kt", ".kts", ".scala", ".go", ".rs", ".swift", ".js", ".jsx",
  ".ts", ".tsx", ".mjs", ".cjs", ".py", ".rb", ".php", ".lua", ".gd", ".hlsl",
  ".glsl", ".shader", ".cg", ".vert", ".frag", ".comp", ".asm", ".s", ".dart",
  ".zig", ".nim", ".v", ".sv", ".vhd", ".sql", ".sh", ".ps1", ".pl", ".r",
]);
const IMAGE_EXTENSIONS = new Set([".png", ".jpg", ".jpeg", ".gif", ".bmp", ".webp", ".tga", ".tif", ".tiff", ".dds", ".ico"]);

function ext(name) {
  const base = name.split("/").pop();
  const i = base.lastIndexOf(".");
  return i > 0 ? base.slice(i).toLowerCase() : "";
}

function startsWith(b, sig, at = 0) {
  if (b.length < at + sig.length) return false;
  for (let i = 0; i < sig.length; i++) if (b[at + i] !== sig[i]) return false;
  return true;
}

export function isText(head) {
  if (head.length === 0) return true;
  const n = Math.min(head.length, 65536);
  for (let i = 0; i < n; i++) if (head[i] === 0) return false;
  const m = Math.min(head.length, 8192);
  let ok = 0;
  for (let i = 0; i < m; i++) {
    const b = head[i];
    if (b === 9 || b === 10 || b === 13 || (b >= 32 && b < 127) || b >= 128) ok++;
  }
  return ok / m >= 0.95;
}

export function detect(bytes, name) {
  const h = bytes.subarray(0, 65536);
  const e = ext(name);
  const s = (str) => Array.from(str, (c) => c.charCodeAt(0));
  if (startsWith(h, [0x4d, 0x5a])) return "pe";
  if (startsWith(h, [0x7f, 0x45, 0x4c, 0x46])) return "elf";
  for (const sig of [[0xfe, 0xed, 0xfa, 0xce], [0xfe, 0xed, 0xfa, 0xcf], [0xce, 0xfa, 0xed, 0xfe], [0xcf, 0xfa, 0xed, 0xfe]]) {
    if (startsWith(h, sig)) return "macho";
  }
  if (startsWith(h, [0xca, 0xfe, 0xba, 0xbe])) return e === ".class" ? "java-class" : "macho";
  if (startsWith(h, s("XEX2"))) return "xex";
  if (startsWith(h, s("dex\n"))) return "dex";
  if (startsWith(h, [0x00, 0x61, 0x73, 0x6d])) return "wasm";
  if (startsWith(h, [0x50, 0x4b, 0x03, 0x04])) return "zip";
  if (h.length > 262 && startsWith(h, s("ustar"), 257)) return "tar";
  if (startsWith(h, [0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]) || startsWith(h, [0xff, 0xd8, 0xff]) ||
      startsWith(h, s("GIF87a")) || startsWith(h, s("GIF89a")) || startsWith(h, s("BM")) ||
      (startsWith(h, s("RIFF")) && startsWith(h, s("WEBP"), 8)) || startsWith(h, s("DDS "))) return "image";
  if (IMAGE_EXTENSIONS.has(e)) return "image";
  if (isText(h)) return CODE_EXTENSIONS.has(e) ? "code" : "text";
  return "binary";
}

export function normalize(raw) {
  let s = raw.replace(/\s+/g, " ").trim();
  if (s.length < 6) return null;
  s = s.slice(0, MAX_LEN);
  let letters = 0, good = 0;
  for (const ch of s) {
    const c = ch.charCodeAt(0);
    const isLetter = (c >= 65 && c <= 90) || (c >= 97 && c <= 122);
    if (isLetter) letters++;
    if (isLetter || (c >= 48 && c <= 57) || c === 32) good++;
  }
  if (letters < 4) return null;
  if (good * 10 < s.length * 6) return null;
  return s;
}

function latin1(bytes) {
  // windows-1252 decoding maps 0x00-0x7f to themselves, which is all the regexes look at
  return new TextDecoder("windows-1252").decode(bytes);
}

export function extractStrings(bytes, { isCode, isText: textFile }) {
  const text = latin1(bytes);
  const feats = new Set();
  for (const m of text.matchAll(ASCII_RUN)) {
    const run = m[0];
    if (run.includes('"')) {
      for (const lm of run.matchAll(LITERAL)) {
        for (const piece of lm[1].split(ESCAPE)) {
          const n = normalize(piece);
          if (n) feats.add(n);
        }
      }
    }
    if (!isCode) {
      const n = normalize(run);
      if (n) feats.add(n);
    }
  }
  if (!textFile) {
    for (const m of text.matchAll(UTF16_RUN)) {
      let run = "";
      for (let i = 0; i < m[0].length; i += 2) run += m[0][i];
      const n = normalize(run);
      if (n) feats.add(n);
    }
  }
  return feats;
}

export function splitFeatures(feats) {
  const specific = [], symbols = [];
  for (const f of feats) (SYMBOL.test(f) ? symbols : specific).push(f);
  return { specific, symbols };
}

export function findMarkers(bytes) {
  const text = latin1(bytes);
  const found = new Set();
  for (const m of text.matchAll(MARKER)) found.add(m[1]);
  for (const m of text.matchAll(MARKER16)) {
    let id = "";
    for (let i = 0; i < m[1].length; i += 2) id += m[1][i];
    found.add(id);
  }
  return [...found].filter((x) => ID_RE.test(x)).sort();
}

const enc = new TextEncoder();

async function sha256(bytes) {
  return new Uint8Array(await globalThis.crypto.subtle.digest("SHA-256", bytes));
}

function hex(bytes) {
  let out = "";
  for (const b of bytes) out += b.toString(16).padStart(2, "0");
  return out;
}

export async function stringHash(s) {
  const prefix = enc.encode(STRING_DOMAIN + "\x00");
  const body = enc.encode(s);
  const buf = new Uint8Array(prefix.length + body.length);
  buf.set(prefix, 0);
  buf.set(body, prefix.length);
  return hex((await sha256(buf)).subarray(0, 8));
}

function keep(hexHash, s) {
  if (s <= 0) return true;
  return (BigInt("0x" + hexHash) >> BigInt(64 - s)) === 0n;
}

export function subsample(hashes, cap) {
  const uniq = [...new Set(hashes)];
  let s = 0;
  let kept = uniq;
  while (kept.length > cap && s < 63) {
    s += 1;
    kept = kept.filter((h) => keep(h, s));
  }
  kept.sort();
  return { s, n: uniq.length, h: kept };
}

// UTF-8, each invalid sequence replaced by U+FFFD. If the replacements outnumber the other characters from U+0080
// up, the file is mostly not UTF-8, so Latin-1 instead: one character for each byte.
export function decodeText(bytes) {
  const text = new TextDecoder("utf-8", { ignoreBOM: true }).decode(bytes);
  let bad = 0, wide = 0;
  for (const ch of text) {
    const c = ch.codePointAt(0);
    if (c === 0xfffd) bad++;
    else if (c >= 0x80) wide++;
  }
  if (bad && bad > wide) {
    let s = "";
    for (let i = 0; i < bytes.length; i += 8192) s += String.fromCharCode.apply(null, bytes.subarray(i, i + 8192));
    return s;
  }
  return text;
}

export function isMarkup(text, name) {
  return MARKUP_EXTENSIONS.has(ext(name)) || LEAD.test(text);
}

// Remove each span from an opening to the first closing after it, left to right, in one pass, as prose.py does.
// The opening counts only when a character of ends follows it, if ends is given. The closing is followed by any
// characters of after, then ">" if after is given. Letters match in either ASCII case. Linear in the text.
function removeSpans(text, opening, ends, closing, after) {
  const low = text.replace(/[A-Z]+/g, (m) => m.toLowerCase());
  const out = [];
  let at = 0;
  for (;;) {
    let s = low.indexOf(opening, at);
    while (s >= 0 && ends && (s + opening.length >= low.length || !ends.includes(low[s + opening.length]))) {
      s = low.indexOf(opening, s + 1);
    }
    if (s < 0) break;
    let c = low.indexOf(closing, s + opening.length);
    let end = -1;
    while (c >= 0) {
      let e = c + closing.length;
      if (!after) { end = e; break; }
      while (e < low.length && after.includes(low[e])) e++;
      if (e < low.length && low[e] === ">") { end = e + 1; break; }
      c = low.indexOf(closing, c + 1);
    }
    if (end < 0) break;
    out.push(text.slice(at, s));
    at = end;
  }
  out.push(text.slice(at));
  return out.join("");
}

export function stripMarkup(text) {
  text = removeSpans(text, "<!--", "", "-->", "");
  text = text.replace(CDATA, "");
  text = removeSpans(text, "<script", SPACE + "/>", "</script", SPACE);
  text = removeSpans(text, "<style", SPACE + "/>", "</style", SPACE);
  text = text.replace(TAG, "");
  return text.replace(REF, (whole, dec, hexa, named) => {
    let cp;
    if (named !== undefined) {
      cp = ENTITIES.get(named);
    } else {
      cp = dec !== undefined ? parseInt(dec, 10) : parseInt(hexa, 16);
      if (!(cp > 0 && cp <= 0x10ffff) || (cp >= 0xd800 && cp <= 0xdfff)) cp = undefined;
    }
    return cp === undefined ? "" : String.fromCodePoint(cp);   // a reference that names no character goes
  });
}

export function normalizeProse(text) {
  return text.normalize("NFKC").toLowerCase().replaceAll("\u03c2", "\u03c3").replace(FILLERS, "").replace(NOT_KEPT, "");
}

// After NFKC every step works on one character at a time, so the text is taken in pieces, never splitting a
// surrogate pair, and no more of it than fills the stream.
export function proseStream(bytes, name) {
  let text = decodeText(bytes);
  if (isMarkup(text, name)) text = stripMarkup(text);
  text = text.normalize("NFKC");
  const parts = [];
  let size = 0;
  for (let s = 0; s < text.length && size < PROSE_MAX_STREAM;) {
    let e = Math.min(text.length, s + 1048576);
    if (e < text.length && text.charCodeAt(e) >= 0xdc00 && text.charCodeAt(e) <= 0xdfff) e++;
    const piece = enc.encode(text.slice(s, e).toLowerCase().replaceAll("\u03c2", "\u03c3").replace(FILLERS, "")
      .replace(NOT_KEPT, ""));
    parts.push(piece);
    size += piece.length;
    s = e;
  }
  const out = new Uint8Array(Math.min(size, PROSE_MAX_STREAM));
  let at = 0;
  for (const piece of parts) {
    const take = Math.min(piece.length, out.length - at);
    out.set(piece.subarray(0, take), at);
    at += take;
    if (at >= out.length) break;
  }
  return out;
}

let BUZ = null;
async function buzTable() {   // T[i]: the first 4 bytes of SHA-256("dm/buz/v1" || i), as the chunking layer has it
  if (!BUZ) {
    const prefix = enc.encode("dm/buz/v1");
    const table = new Uint32Array(256);
    await Promise.all(Array.from({ length: 256 }, async (_, i) => {
      const buf = new Uint8Array(prefix.length + 1);
      buf.set(prefix, 0);
      buf[prefix.length] = i;
      const d = await sha256(buf);
      table[i] = ((d[0] << 24) | (d[1] << 16) | (d[2] << 8) | d[3]) >>> 0;
    }));
    BUZ = table;
  }
  return BUZ;
}

// The selection hash of each k-gram, by where it starts: sum of T[b] * P^j over its k bytes, mod 2^32.
export function rolling(stream, table, k = PROSE_K) {
  const n = stream.length - k + 1;
  if (n <= 0) return new Uint32Array(0);
  const out = new Uint32Array(n);
  let top = 1;   // P^(k-1)
  for (let j = 0; j < k - 1; j++) top = Math.imul(top, BUZ_P) >>> 0;
  let x = 0;
  for (let m = 0; m < k; m++) x = (Math.imul(x, BUZ_P) + table[stream[m]]) >>> 0;
  out[0] = x;
  for (let i = 1; i < n; i++) {
    x = (Math.imul((x - Math.imul(table[stream[i - 1]], top)) | 0, BUZ_P) + table[stream[i + k - 1]]) >>> 0;
    out[i] = x;
  }
  return out;
}

// Where the selected k-grams start: in every window of w in a row, the leftmost smallest.
export function selectStarts(h, w = PROSE_W) {
  const n = h.length;
  if (n === 0) return [];
  if (n <= w) {
    let best = 0;
    for (let i = 1; i < n; i++) if (h[i] < h[best]) best = i;
    return [best];
  }
  const queue = new Int32Array(n);
  let head = 0, tail = 0;
  const picked = [];
  for (let i = 0; i < n; i++) {
    while (tail > head && h[queue[tail - 1]] > h[i]) tail--;   // an equal one earlier stays: leftmost first
    queue[tail++] = i;
    if (queue[head] <= i - w) head++;
    if (i >= w - 1 && picked[picked.length - 1] !== queue[head]) picked.push(queue[head]);   // in order, once
  }
  return picked;
}

export async function proseHashes(bytes, name, { k = PROSE_K, w = PROSE_W } = {}) {
  const stream = proseStream(bytes, name);
  const picked = selectStarts(rolling(stream, await buzTable(), k), w);
  const starts = [];   // a k-gram equal to the one picked just before it is not hashed again
  for (let t = 0; t < picked.length; t++) {
    let same = t > 0;
    for (let j = 0; same && j < k; j++) same = stream[picked[t] + j] === stream[picked[t - 1] + j];
    if (!same) starts.push(picked[t]);
  }
  const prefix = enc.encode(PROSE_DOMAIN + "\x00");
  const one = async (s) => {
    const buf = new Uint8Array(prefix.length + k);
    buf.set(prefix, 0);
    buf.set(stream.subarray(s, s + k), prefix.length);
    return hex((await sha256(buf)).subarray(0, 8));
  };
  const out = new Set();
  for (let i = 0; i < starts.length; i += 2000) {
    for (const h of await Promise.all(starts.slice(i, i + 2000).map(one))) out.add(h);
  }
  return [...out].sort();
}

export async function fingerprintBytes(bytes, name, { onProgress } = {}) {
  const kind = detect(bytes, name);
  const entry = { path: name, size: bytes.length, kind, sha256: hex(await sha256(bytes)) };
  if (bytes.length === 0) return entry;
  if (kind !== "image" && kind !== "zip" && kind !== "tar") {
    const all = extractStrings(bytes, { isCode: kind === "code", isText: kind === "code" || kind === "text" });
    const { specific, symbols } = splitFeatures(all);
    const total = specific.length + symbols.length;
    let done = 0;
    const hashAll = async (list) => {
      const out = [];
      for (let i = 0; i < list.length; i += 2000) {
        out.push(...await Promise.all(list.slice(i, i + 2000).map(stringHash)));
        done += Math.min(2000, list.length - i);
        if (onProgress && total) onProgress(done / total);
      }
      return out;
    };
    const sh = await hashAll(specific);
    const yh = await hashAll(symbols);
    if (sh.length) entry.strings = subsample(sh, QUERY_CAP);
    if (yh.length) entry.symbols = subsample(yh, QUERY_CAP);
  }
  if (kind === "text" && bytes.length <= PROSE_MAX_BYTES) {
    const ph = await proseHashes(bytes, name);
    if (ph.length) entry.prose = subsample(ph, QUERY_CAP);
  }
  const markers = findMarkers(bytes);
  if (markers.length) entry.markers = markers;
  return entry;
}

export async function fingerprintFile(file, opts = {}) {
  const bytes = new Uint8Array(await file.arrayBuffer());
  const entry = await fingerprintBytes(bytes, file.name, opts);
  return {
    format: "grantstamp.bundle/1",
    generator: "grantstamp-web/0.1.0",
    root: file.name,
    kind: "file",
    files: [entry],
    stats: { files: 1, bytes: bytes.length, skipped: 0, truncated: 0, excluded: 0 },
  };
}
