// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Grantstamp Authors
// Grantstamp in-browser fingerprinting: SHA-256, the strings layer and embedded
// markers, computed exactly like the Python reference (grantstamp/fingerprint).
// The file never leaves the browser; only these digests are sent.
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
