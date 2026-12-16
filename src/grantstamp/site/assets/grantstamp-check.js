// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Grantstamp Authors
// Grantstamp in-browser fingerprinting: SHA-256, the strings layer, the prose layer
// of plain text (0.7.5) and embedded markers, computed exactly like the Python
// reference (grantstamp/fingerprint). The file never leaves the browser; only these
// digests are sent.
// Works in browsers and in Node 18+ (globalThis.crypto.subtle).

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
const MARK_RUN = 30;   // combining marks in a row that NFKC sees (UAX #15 allows 30)
const BUZ_P = 0x9e3779b1;
const MARKUP_EXTENSIONS = new Set([".html", ".htm", ".xhtml", ".xht", ".xml", ".svg", ".rss", ".atom", ".opf", ".ncx",
  ".xsl", ".xslt", ".dtd", ".ent"]);
// Names of plain text, Markdown and the like: such a file is read as it is, whatever it starts with (seventh review)
const TEXT_EXTENSIONS = new Set([".txt", ".text", ".md", ".markdown", ".mdown", ".mkd", ".mkdn", ".mdwn", ".mkdown",
  ".mdx", ".rmd", ".qmd", ".rst", ".adoc", ".asciidoc", ".org"]);
const UTF16_XML = [[0x3c, 0x00, 0x3f, 0x00, 0x78, 0x00], [0x00, 0x3c, 0x00, 0x3f, 0x00, 0x78]];   // "<?x" in UTF-16
// How markup begins, in XML and in HTML, as filetypes.py's MARKUP_START has it: an XML declaration, a comment, a
// document type declaration and white space, one of the tags browsers know HTML by and a space or ">", the start tag
// of an HTML element, white space or none and "/>" or ">", or another start tag with an attribute or with another
// tag after it (twelfth to fifteenth reviews).
const HTML_TAGS = ["html", "head", "script", "iframe", "h1", "div", "font", "table", "a", "style", "title", "b", "body",
  "br", "p"];
// The elements of HTML, as the HTML standard's section 4 has them, and svg and math, as filetypes.py has them
const HTML_ELEMENTS = [
  "html", "head", "title", "base", "link", "meta", "style", "body", "article", "section", "nav", "aside", "h1", "h2",
  "h3", "h4", "h5", "h6", "hgroup", "header", "footer", "address", "p", "hr", "pre", "blockquote", "ol", "ul", "menu",
  "li", "dl", "dt", "dd", "figure", "figcaption", "main", "search", "div", "a", "em", "strong", "small", "s", "cite",
  "q", "dfn", "abbr", "ruby", "rt", "rp", "data", "time", "code", "var", "samp", "kbd", "sub", "sup", "i", "b", "u",
  "mark", "bdi", "bdo", "span", "br", "wbr", "ins", "del", "picture", "source", "img", "iframe", "embed", "object",
  "video", "audio", "track", "map", "area", "table", "caption", "colgroup", "col", "tbody", "thead", "tfoot", "tr",
  "td", "th", "form", "label", "input", "button", "select", "datalist", "optgroup", "option", "textarea", "output",
  "progress", "meter", "fieldset", "legend", "selectedcontent", "details", "summary", "dialog", "script",
  "noscript", "template", "slot", "canvas", "svg", "math"];
const eitherCase = (word) => word.replace(/[a-z]/g, (c) => `[${c.toUpperCase()}${c}]`);
const TAG_START = "<[A-Za-z][A-Za-z0-9._:-]*", WS = "[\\t\\n\\f\\r ]";
const MARKUP_START = new RegExp("^(?:" + ["<\\?xml", "<!--", "<!" + eitherCase("doctype") + WS,
  "<(?:" + HTML_TAGS.map(eitherCase).join("|") + ")[ >]",
  "<(?:" + HTML_ELEMENTS.map(eitherCase).join("|") + ")" + WS + "*\\/?>",
  TAG_START + WS + "+[A-Za-z_:][A-Za-z0-9._:-]*" + WS + "*=",
  TAG_START + WS + "*\\/?>" + WS + "*<"].join("|") + ")");
const SNIFF = 1445;   // bytes of a file's start that are looked at, after a byte order mark, as 7.1 reads a header
// Code and generated data known by their names, which get no prose layer though they are of kind text, as
// filetypes.py has them: build files, source maps, libtool's libraries, dvips' encodings, METAFONT sources,
// pkg-config files, certificates and keys, PostScript and font metrics, syntax definitions, TypeScript's default
// configurations and build info, and TeX's file indexes (eleventh to fifteenth reviews).
const NOT_PROSE_EXTENSIONS = new Set([".map", ".cmake", ".mk", ".mak", ".bat", ".cmd", ".la", ".lai", ".enc", ".m4",
  ".am", ".ac", ".mf", ".pc", ".tsbuildinfo", ".pem", ".crt", ".cer", ".csr", ".key", ".pub", ".p7b", ".p7c", ".crl",
  ".ps", ".eps", ".pro", ".afm", ".pfa", ".lang"]);
const NOT_PROSE_NAMES = new Set(["makefile", "gnumakefile", "cmakelists.txt", "cmakecache.txt", "configure",
  "config.status", "libtool", "ls-r", "id_rsa", "id_dsa", "id_ecdsa", "id_ed25519", "authorized_keys", "known_hosts",
  "tsconfig.json", "jsconfig.json"]);
const NOT_PROSE_PREFIXES = ["ls-r-", "makefile."];
// Python packages' metadata: the prose layer reads only what follows the header (readText), as filetypes.py has it
const METADATA_NAMES = new Set(["metadata", "pkg-info"]);

// A Python package's metadata by its name: METADATA, PKG-INFO, or a name that ends with ".egg-info", case aside
export function isMetadata(name) {
  const base = name.split("/").pop().toLowerCase();
  return METADATA_NAMES.has(base) || base.endsWith(".egg-info");
}
const SPACE = "\t\n\f\r ";
const REF = /&(#[0-9]+;?|#[xX][0-9a-fA-F]+;?|[^\t\n\f <&#;]{1,32};?)/gu;   // as Python's html.unescape finds them
const NOT_KEPT = /[^\p{L}\p{N}]+/gu;
const FILLERS = /[\u115f\u1160\u3164\uffa0]/g;   // Hangul fillers: letters that show nothing
// numeric references to 0x80 to 0x9F, as HTML reads them: the characters of Windows-1252
const WINDOWS_1252 = new Map([[0x80, 0x20ac], [0x82, 0x201a], [0x83, 0x192], [0x84, 0x201e], [0x85, 0x2026],
  [0x86, 0x2020], [0x87, 0x2021], [0x88, 0x2c6], [0x89, 0x2030], [0x8a, 0x160], [0x8b, 0x2039], [0x8c, 0x152],
  [0x8e, 0x17d], [0x91, 0x2018], [0x92, 0x2019], [0x93, 0x201c], [0x94, 0x201d], [0x95, 0x2022], [0x96, 0x2013],
  [0x97, 0x2014], [0x98, 0x2dc], [0x99, 0x2122], [0x9a, 0x161], [0x9b, 0x203a], [0x9c, 0x153], [0x9e, 0x17e],
  [0x9f, 0x178]]);
// Unicode's Default_Ignorable_Code_Point, as Unicode 17.0 lists it, as prose.py has it: a fixed list, so every
// runtime removes the same, whichever Unicode it knows
export const IGNORABLE = [[0x00ad, 0x00ad], [0x034f, 0x034f], [0x061c, 0x061c], [0x115f, 0x1160], [0x17b4, 0x17b5],
  [0x180b, 0x180f], [0x200b, 0x200f], [0x202a, 0x202e], [0x2060, 0x206f], [0x3164, 0x3164], [0xfe00, 0xfe0f],
  [0xfeff, 0xfeff], [0xffa0, 0xffa0], [0xfff0, 0xfff8], [0x1bca0, 0x1bca3], [0x1d173, 0x1d17a], [0xe0000, 0xe0fff]];
// noncharacters: U+FDD0 to U+FDEF, and the last two code points of every plane
export const NONCHARACTERS = [[0xfdd0, 0xfdef]].concat(Array.from({ length: 17 }, (_, p) => [p * 0x10000 + 0xfffe,
  p * 0x10000 + 0xffff]));
const IGNORED = new RegExp("[\\x00-\\x1f\\x7f-\\x9f" + IGNORABLE.concat(NONCHARACTERS)
  .map(([a, b]) => `\\u{${a.toString(16)}}-\\u{${b.toString(16)}}`).join("") + "]+", "gu");
const NAME_END = "\t\n\f\r />";     // what ends a tag's name
const BETWEEN = "\t\n\f\r /";       // what may stand between a tag's attributes
const ATTR_END = "\t\n\f\r />=";    // what ends an attribute's name, after its first character
const VALUE_END = "\t\n\f\r >";     // what ends a value without quotes
const WHITE = "\t\n\f\r ";
const DROPPED = new Set(["script", "style"]);   // their text is never shown
// their text is read as it is, without markup in it: a browser shows it as text, or in a title, or not at all
const KEPT = new Set(["title", "textarea", "xmp", "iframe", "noembed", "noframes", "noscript"]);
const isLetter = (c) => (c >= "a" && c <= "z") || (c >= "A" && c <= "Z");
// HTML's named character references, as Python's html.entities.html5 holds them: name, then the code points of
// what it stands for, in hex
const HTML5_TABLE = (
  "AElig=c6,AElig;=c6,AMP=26,AMP;=26,Aacute=c1,Aacute;=c1,Abreve;=102,Acirc=c2,Acirc;=c2,Acy;=410,Afr;=1d504," +
  "Agrave=c0,Agrave;=c0,Alpha;=391,Amacr;=100,And;=2a53,Aogon;=104,Aopf;=1d538,ApplyFunction;=2061,Aring=c5," +
  "Aring;=c5,Ascr;=1d49c,Assign;=2254,Atilde=c3,Atilde;=c3,Auml=c4,Auml;=c4,Backslash;=2216,Barv;=2ae7," +
  "Barwed;=2306,Bcy;=411,Because;=2235,Bernoullis;=212c,Beta;=392,Bfr;=1d505,Bopf;=1d539,Breve;=2d8,Bscr;=212c," +
  "Bumpeq;=224e,CHcy;=427,COPY=a9,COPY;=a9,Cacute;=106,Cap;=22d2,CapitalDifferentialD;=2145,Cayleys;=212d," +
  "Ccaron;=10c,Ccedil=c7,Ccedil;=c7,Ccirc;=108,Cconint;=2230,Cdot;=10a,Cedilla;=b8,CenterDot;=b7,Cfr;=212d," +
  "Chi;=3a7,CircleDot;=2299,CircleMinus;=2296,CirclePlus;=2295,CircleTimes;=2297,ClockwiseContourIntegral;=2232," +
  "CloseCurlyDoubleQuote;=201d,CloseCurlyQuote;=2019,Colon;=2237,Colone;=2a74,Congruent;=2261,Conint;=222f," +
  "ContourIntegral;=222e,Copf;=2102,Coproduct;=2210,CounterClockwiseContourIntegral;=2233,Cross;=2a2f," +
  "Cscr;=1d49e,Cup;=22d3,CupCap;=224d,DD;=2145,DDotrahd;=2911,DJcy;=402,DScy;=405,DZcy;=40f,Dagger;=2021," +
  "Darr;=21a1,Dashv;=2ae4,Dcaron;=10e,Dcy;=414,Del;=2207,Delta;=394,Dfr;=1d507,DiacriticalAcute;=b4," +
  "DiacriticalDot;=2d9,DiacriticalDoubleAcute;=2dd,DiacriticalGrave;=60,DiacriticalTilde;=2dc,Diamond;=22c4," +
  "DifferentialD;=2146,Dopf;=1d53b,Dot;=a8,DotDot;=20dc,DotEqual;=2250,DoubleContourIntegral;=222f,DoubleDot;=a8," +
  "DoubleDownArrow;=21d3,DoubleLeftArrow;=21d0,DoubleLeftRightArrow;=21d4,DoubleLeftTee;=2ae4," +
  "DoubleLongLeftArrow;=27f8,DoubleLongLeftRightArrow;=27fa,DoubleLongRightArrow;=27f9,DoubleRightArrow;=21d2," +
  "DoubleRightTee;=22a8,DoubleUpArrow;=21d1,DoubleUpDownArrow;=21d5,DoubleVerticalBar;=2225,DownArrow;=2193," +
  "DownArrowBar;=2913,DownArrowUpArrow;=21f5,DownBreve;=311,DownLeftRightVector;=2950,DownLeftTeeVector;=295e," +
  "DownLeftVector;=21bd,DownLeftVectorBar;=2956,DownRightTeeVector;=295f,DownRightVector;=21c1," +
  "DownRightVectorBar;=2957,DownTee;=22a4,DownTeeArrow;=21a7,Downarrow;=21d3,Dscr;=1d49f,Dstrok;=110,ENG;=14a," +
  "ETH=d0,ETH;=d0,Eacute=c9,Eacute;=c9,Ecaron;=11a,Ecirc=ca,Ecirc;=ca,Ecy;=42d,Edot;=116,Efr;=1d508,Egrave=c8," +
  "Egrave;=c8,Element;=2208,Emacr;=112,EmptySmallSquare;=25fb,EmptyVerySmallSquare;=25ab,Eogon;=118,Eopf;=1d53c," +
  "Epsilon;=395,Equal;=2a75,EqualTilde;=2242,Equilibrium;=21cc,Escr;=2130,Esim;=2a73,Eta;=397,Euml=cb,Euml;=cb," +
  "Exists;=2203,ExponentialE;=2147,Fcy;=424,Ffr;=1d509,FilledSmallSquare;=25fc,FilledVerySmallSquare;=25aa," +
  "Fopf;=1d53d,ForAll;=2200,Fouriertrf;=2131,Fscr;=2131,GJcy;=403,GT=3e,GT;=3e,Gamma;=393,Gammad;=3dc," +
  "Gbreve;=11e,Gcedil;=122,Gcirc;=11c,Gcy;=413,Gdot;=120,Gfr;=1d50a,Gg;=22d9,Gopf;=1d53e,GreaterEqual;=2265," +
  "GreaterEqualLess;=22db,GreaterFullEqual;=2267,GreaterGreater;=2aa2,GreaterLess;=2277,GreaterSlantEqual;=2a7e," +
  "GreaterTilde;=2273,Gscr;=1d4a2,Gt;=226b,HARDcy;=42a,Hacek;=2c7,Hat;=5e,Hcirc;=124,Hfr;=210c," +
  "HilbertSpace;=210b,Hopf;=210d,HorizontalLine;=2500,Hscr;=210b,Hstrok;=126,HumpDownHump;=224e,HumpEqual;=224f," +
  "IEcy;=415,IJlig;=132,IOcy;=401,Iacute=cd,Iacute;=cd,Icirc=ce,Icirc;=ce,Icy;=418,Idot;=130,Ifr;=2111,Igrave=cc," +
  "Igrave;=cc,Im;=2111,Imacr;=12a,ImaginaryI;=2148,Implies;=21d2,Int;=222c,Integral;=222b,Intersection;=22c2," +
  "InvisibleComma;=2063,InvisibleTimes;=2062,Iogon;=12e,Iopf;=1d540,Iota;=399,Iscr;=2110,Itilde;=128,Iukcy;=406," +
  "Iuml=cf,Iuml;=cf,Jcirc;=134,Jcy;=419,Jfr;=1d50d,Jopf;=1d541,Jscr;=1d4a5,Jsercy;=408,Jukcy;=404,KHcy;=425," +
  "KJcy;=40c,Kappa;=39a,Kcedil;=136,Kcy;=41a,Kfr;=1d50e,Kopf;=1d542,Kscr;=1d4a6,LJcy;=409,LT=3c,LT;=3c," +
  "Lacute;=139,Lambda;=39b,Lang;=27ea,Laplacetrf;=2112,Larr;=219e,Lcaron;=13d,Lcedil;=13b,Lcy;=41b," +
  "LeftAngleBracket;=27e8,LeftArrow;=2190,LeftArrowBar;=21e4,LeftArrowRightArrow;=21c6,LeftCeiling;=2308," +
  "LeftDoubleBracket;=27e6,LeftDownTeeVector;=2961,LeftDownVector;=21c3,LeftDownVectorBar;=2959,LeftFloor;=230a," +
  "LeftRightArrow;=2194,LeftRightVector;=294e,LeftTee;=22a3,LeftTeeArrow;=21a4,LeftTeeVector;=295a," +
  "LeftTriangle;=22b2,LeftTriangleBar;=29cf,LeftTriangleEqual;=22b4,LeftUpDownVector;=2951,LeftUpTeeVector;=2960," +
  "LeftUpVector;=21bf,LeftUpVectorBar;=2958,LeftVector;=21bc,LeftVectorBar;=2952,Leftarrow;=21d0," +
  "Leftrightarrow;=21d4,LessEqualGreater;=22da,LessFullEqual;=2266,LessGreater;=2276,LessLess;=2aa1," +
  "LessSlantEqual;=2a7d,LessTilde;=2272,Lfr;=1d50f,Ll;=22d8,Lleftarrow;=21da,Lmidot;=13f,LongLeftArrow;=27f5," +
  "LongLeftRightArrow;=27f7,LongRightArrow;=27f6,Longleftarrow;=27f8,Longleftrightarrow;=27fa," +
  "Longrightarrow;=27f9,Lopf;=1d543,LowerLeftArrow;=2199,LowerRightArrow;=2198,Lscr;=2112,Lsh;=21b0,Lstrok;=141," +
  "Lt;=226a,Map;=2905,Mcy;=41c,MediumSpace;=205f,Mellintrf;=2133,Mfr;=1d510,MinusPlus;=2213,Mopf;=1d544," +
  "Mscr;=2133,Mu;=39c,NJcy;=40a,Nacute;=143,Ncaron;=147,Ncedil;=145,Ncy;=41d,NegativeMediumSpace;=200b," +
  "NegativeThickSpace;=200b,NegativeThinSpace;=200b,NegativeVeryThinSpace;=200b,NestedGreaterGreater;=226b," +
  "NestedLessLess;=226a,NewLine;=a,Nfr;=1d511,NoBreak;=2060,NonBreakingSpace;=a0,Nopf;=2115,Not;=2aec," +
  "NotCongruent;=2262,NotCupCap;=226d,NotDoubleVerticalBar;=2226,NotElement;=2209,NotEqual;=2260," +
  "NotEqualTilde;=2242+338,NotExists;=2204,NotGreater;=226f,NotGreaterEqual;=2271,NotGreaterFullEqual;=2267+338," +
  "NotGreaterGreater;=226b+338,NotGreaterLess;=2279,NotGreaterSlantEqual;=2a7e+338,NotGreaterTilde;=2275," +
  "NotHumpDownHump;=224e+338,NotHumpEqual;=224f+338,NotLeftTriangle;=22ea,NotLeftTriangleBar;=29cf+338," +
  "NotLeftTriangleEqual;=22ec,NotLess;=226e,NotLessEqual;=2270,NotLessGreater;=2278,NotLessLess;=226a+338," +
  "NotLessSlantEqual;=2a7d+338,NotLessTilde;=2274,NotNestedGreaterGreater;=2aa2+338,NotNestedLessLess;=2aa1+338," +
  "NotPrecedes;=2280,NotPrecedesEqual;=2aaf+338,NotPrecedesSlantEqual;=22e0,NotReverseElement;=220c," +
  "NotRightTriangle;=22eb,NotRightTriangleBar;=29d0+338,NotRightTriangleEqual;=22ed,NotSquareSubset;=228f+338," +
  "NotSquareSubsetEqual;=22e2,NotSquareSuperset;=2290+338,NotSquareSupersetEqual;=22e3,NotSubset;=2282+20d2," +
  "NotSubsetEqual;=2288,NotSucceeds;=2281,NotSucceedsEqual;=2ab0+338,NotSucceedsSlantEqual;=22e1," +
  "NotSucceedsTilde;=227f+338,NotSuperset;=2283+20d2,NotSupersetEqual;=2289,NotTilde;=2241,NotTildeEqual;=2244," +
  "NotTildeFullEqual;=2247,NotTildeTilde;=2249,NotVerticalBar;=2224,Nscr;=1d4a9,Ntilde=d1,Ntilde;=d1,Nu;=39d," +
  "OElig;=152,Oacute=d3,Oacute;=d3,Ocirc=d4,Ocirc;=d4,Ocy;=41e,Odblac;=150,Ofr;=1d512,Ograve=d2,Ograve;=d2," +
  "Omacr;=14c,Omega;=3a9,Omicron;=39f,Oopf;=1d546,OpenCurlyDoubleQuote;=201c,OpenCurlyQuote;=2018,Or;=2a54," +
  "Oscr;=1d4aa,Oslash=d8,Oslash;=d8,Otilde=d5,Otilde;=d5,Otimes;=2a37,Ouml=d6,Ouml;=d6,OverBar;=203e," +
  "OverBrace;=23de,OverBracket;=23b4,OverParenthesis;=23dc,PartialD;=2202,Pcy;=41f,Pfr;=1d513,Phi;=3a6,Pi;=3a0," +
  "PlusMinus;=b1,Poincareplane;=210c,Popf;=2119,Pr;=2abb,Precedes;=227a,PrecedesEqual;=2aaf," +
  "PrecedesSlantEqual;=227c,PrecedesTilde;=227e,Prime;=2033,Product;=220f,Proportion;=2237,Proportional;=221d," +
  "Pscr;=1d4ab,Psi;=3a8,QUOT=22,QUOT;=22,Qfr;=1d514,Qopf;=211a,Qscr;=1d4ac,RBarr;=2910,REG=ae,REG;=ae," +
  "Racute;=154,Rang;=27eb,Rarr;=21a0,Rarrtl;=2916,Rcaron;=158,Rcedil;=156,Rcy;=420,Re;=211c,ReverseElement;=220b," +
  "ReverseEquilibrium;=21cb,ReverseUpEquilibrium;=296f,Rfr;=211c,Rho;=3a1,RightAngleBracket;=27e9," +
  "RightArrow;=2192,RightArrowBar;=21e5,RightArrowLeftArrow;=21c4,RightCeiling;=2309,RightDoubleBracket;=27e7," +
  "RightDownTeeVector;=295d,RightDownVector;=21c2,RightDownVectorBar;=2955,RightFloor;=230b,RightTee;=22a2," +
  "RightTeeArrow;=21a6,RightTeeVector;=295b,RightTriangle;=22b3,RightTriangleBar;=29d0,RightTriangleEqual;=22b5," +
  "RightUpDownVector;=294f,RightUpTeeVector;=295c,RightUpVector;=21be,RightUpVectorBar;=2954,RightVector;=21c0," +
  "RightVectorBar;=2953,Rightarrow;=21d2,Ropf;=211d,RoundImplies;=2970,Rrightarrow;=21db,Rscr;=211b,Rsh;=21b1," +
  "RuleDelayed;=29f4,SHCHcy;=429,SHcy;=428,SOFTcy;=42c,Sacute;=15a,Sc;=2abc,Scaron;=160,Scedil;=15e,Scirc;=15c," +
  "Scy;=421,Sfr;=1d516,ShortDownArrow;=2193,ShortLeftArrow;=2190,ShortRightArrow;=2192,ShortUpArrow;=2191," +
  "Sigma;=3a3,SmallCircle;=2218,Sopf;=1d54a,Sqrt;=221a,Square;=25a1,SquareIntersection;=2293,SquareSubset;=228f," +
  "SquareSubsetEqual;=2291,SquareSuperset;=2290,SquareSupersetEqual;=2292,SquareUnion;=2294,Sscr;=1d4ae," +
  "Star;=22c6,Sub;=22d0,Subset;=22d0,SubsetEqual;=2286,Succeeds;=227b,SucceedsEqual;=2ab0," +
  "SucceedsSlantEqual;=227d,SucceedsTilde;=227f,SuchThat;=220b,Sum;=2211,Sup;=22d1,Superset;=2283," +
  "SupersetEqual;=2287,Supset;=22d1,THORN=de,THORN;=de,TRADE;=2122,TSHcy;=40b,TScy;=426,Tab;=9,Tau;=3a4," +
  "Tcaron;=164,Tcedil;=162,Tcy;=422,Tfr;=1d517,Therefore;=2234,Theta;=398,ThickSpace;=205f+200a,ThinSpace;=2009," +
  "Tilde;=223c,TildeEqual;=2243,TildeFullEqual;=2245,TildeTilde;=2248,Topf;=1d54b,TripleDot;=20db,Tscr;=1d4af," +
  "Tstrok;=166,Uacute=da,Uacute;=da,Uarr;=219f,Uarrocir;=2949,Ubrcy;=40e,Ubreve;=16c,Ucirc=db,Ucirc;=db,Ucy;=423," +
  "Udblac;=170,Ufr;=1d518,Ugrave=d9,Ugrave;=d9,Umacr;=16a,UnderBar;=5f,UnderBrace;=23df,UnderBracket;=23b5," +
  "UnderParenthesis;=23dd,Union;=22c3,UnionPlus;=228e,Uogon;=172,Uopf;=1d54c,UpArrow;=2191,UpArrowBar;=2912," +
  "UpArrowDownArrow;=21c5,UpDownArrow;=2195,UpEquilibrium;=296e,UpTee;=22a5,UpTeeArrow;=21a5,Uparrow;=21d1," +
  "Updownarrow;=21d5,UpperLeftArrow;=2196,UpperRightArrow;=2197,Upsi;=3d2,Upsilon;=3a5,Uring;=16e,Uscr;=1d4b0," +
  "Utilde;=168,Uuml=dc,Uuml;=dc,VDash;=22ab,Vbar;=2aeb,Vcy;=412,Vdash;=22a9,Vdashl;=2ae6,Vee;=22c1,Verbar;=2016," +
  "Vert;=2016,VerticalBar;=2223,VerticalLine;=7c,VerticalSeparator;=2758,VerticalTilde;=2240,VeryThinSpace;=200a," +
  "Vfr;=1d519,Vopf;=1d54d,Vscr;=1d4b1,Vvdash;=22aa,Wcirc;=174,Wedge;=22c0,Wfr;=1d51a,Wopf;=1d54e,Wscr;=1d4b2," +
  "Xfr;=1d51b,Xi;=39e,Xopf;=1d54f,Xscr;=1d4b3,YAcy;=42f,YIcy;=407,YUcy;=42e,Yacute=dd,Yacute;=dd,Ycirc;=176," +
  "Ycy;=42b,Yfr;=1d51c,Yopf;=1d550,Yscr;=1d4b4,Yuml;=178,ZHcy;=416,Zacute;=179,Zcaron;=17d,Zcy;=417,Zdot;=17b," +
  "ZeroWidthSpace;=200b,Zeta;=396,Zfr;=2128,Zopf;=2124,Zscr;=1d4b5,aacute=e1,aacute;=e1,abreve;=103,ac;=223e," +
  "acE;=223e+333,acd;=223f,acirc=e2,acirc;=e2,acute=b4,acute;=b4,acy;=430,aelig=e6,aelig;=e6,af;=2061,afr;=1d51e," +
  "agrave=e0,agrave;=e0,alefsym;=2135,aleph;=2135,alpha;=3b1,amacr;=101,amalg;=2a3f,amp=26,amp;=26,and;=2227," +
  "andand;=2a55,andd;=2a5c,andslope;=2a58,andv;=2a5a,ang;=2220,ange;=29a4,angle;=2220,angmsd;=2221," +
  "angmsdaa;=29a8,angmsdab;=29a9,angmsdac;=29aa,angmsdad;=29ab,angmsdae;=29ac,angmsdaf;=29ad,angmsdag;=29ae," +
  "angmsdah;=29af,angrt;=221f,angrtvb;=22be,angrtvbd;=299d,angsph;=2222,angst;=c5,angzarr;=237c,aogon;=105," +
  "aopf;=1d552,ap;=2248,apE;=2a70,apacir;=2a6f,ape;=224a,apid;=224b,apos;=27,approx;=2248,approxeq;=224a," +
  "aring=e5,aring;=e5,ascr;=1d4b6,ast;=2a,asymp;=2248,asympeq;=224d,atilde=e3,atilde;=e3,auml=e4,auml;=e4," +
  "awconint;=2233,awint;=2a11,bNot;=2aed,backcong;=224c,backepsilon;=3f6,backprime;=2035,backsim;=223d," +
  "backsimeq;=22cd,barvee;=22bd,barwed;=2305,barwedge;=2305,bbrk;=23b5,bbrktbrk;=23b6,bcong;=224c,bcy;=431," +
  "bdquo;=201e,becaus;=2235,because;=2235,bemptyv;=29b0,bepsi;=3f6,bernou;=212c,beta;=3b2,beth;=2136," +
  "between;=226c,bfr;=1d51f,bigcap;=22c2,bigcirc;=25ef,bigcup;=22c3,bigodot;=2a00,bigoplus;=2a01,bigotimes;=2a02," +
  "bigsqcup;=2a06,bigstar;=2605,bigtriangledown;=25bd,bigtriangleup;=25b3,biguplus;=2a04,bigvee;=22c1," +
  "bigwedge;=22c0,bkarow;=290d,blacklozenge;=29eb,blacksquare;=25aa,blacktriangle;=25b4,blacktriangledown;=25be," +
  "blacktriangleleft;=25c2,blacktriangleright;=25b8,blank;=2423,blk12;=2592,blk14;=2591,blk34;=2593,block;=2588," +
  "bne;=3d+20e5,bnequiv;=2261+20e5,bnot;=2310,bopf;=1d553,bot;=22a5,bottom;=22a5,bowtie;=22c8,boxDL;=2557," +
  "boxDR;=2554,boxDl;=2556,boxDr;=2553,boxH;=2550,boxHD;=2566,boxHU;=2569,boxHd;=2564,boxHu;=2567,boxUL;=255d," +
  "boxUR;=255a,boxUl;=255c,boxUr;=2559,boxV;=2551,boxVH;=256c,boxVL;=2563,boxVR;=2560,boxVh;=256b,boxVl;=2562," +
  "boxVr;=255f,boxbox;=29c9,boxdL;=2555,boxdR;=2552,boxdl;=2510,boxdr;=250c,boxh;=2500,boxhD;=2565,boxhU;=2568," +
  "boxhd;=252c,boxhu;=2534,boxminus;=229f,boxplus;=229e,boxtimes;=22a0,boxuL;=255b,boxuR;=2558,boxul;=2518," +
  "boxur;=2514,boxv;=2502,boxvH;=256a,boxvL;=2561,boxvR;=255e,boxvh;=253c,boxvl;=2524,boxvr;=251c,bprime;=2035," +
  "breve;=2d8,brvbar=a6,brvbar;=a6,bscr;=1d4b7,bsemi;=204f,bsim;=223d,bsime;=22cd,bsol;=5c,bsolb;=29c5," +
  "bsolhsub;=27c8,bull;=2022,bullet;=2022,bump;=224e,bumpE;=2aae,bumpe;=224f,bumpeq;=224f,cacute;=107,cap;=2229," +
  "capand;=2a44,capbrcup;=2a49,capcap;=2a4b,capcup;=2a47,capdot;=2a40,caps;=2229+fe00,caret;=2041,caron;=2c7," +
  "ccaps;=2a4d,ccaron;=10d,ccedil=e7,ccedil;=e7,ccirc;=109,ccups;=2a4c,ccupssm;=2a50,cdot;=10b,cedil=b8," +
  "cedil;=b8,cemptyv;=29b2,cent=a2,cent;=a2,centerdot;=b7,cfr;=1d520,chcy;=447,check;=2713,checkmark;=2713," +
  "chi;=3c7,cir;=25cb,cirE;=29c3,circ;=2c6,circeq;=2257,circlearrowleft;=21ba,circlearrowright;=21bb," +
  "circledR;=ae,circledS;=24c8,circledast;=229b,circledcirc;=229a,circleddash;=229d,cire;=2257,cirfnint;=2a10," +
  "cirmid;=2aef,cirscir;=29c2,clubs;=2663,clubsuit;=2663,colon;=3a,colone;=2254,coloneq;=2254,comma;=2c," +
  "commat;=40,comp;=2201,compfn;=2218,complement;=2201,complexes;=2102,cong;=2245,congdot;=2a6d,conint;=222e," +
  "copf;=1d554,coprod;=2210,copy=a9,copy;=a9,copysr;=2117,crarr;=21b5,cross;=2717,cscr;=1d4b8,csub;=2acf," +
  "csube;=2ad1,csup;=2ad0,csupe;=2ad2,ctdot;=22ef,cudarrl;=2938,cudarrr;=2935,cuepr;=22de,cuesc;=22df," +
  "cularr;=21b6,cularrp;=293d,cup;=222a,cupbrcap;=2a48,cupcap;=2a46,cupcup;=2a4a,cupdot;=228d,cupor;=2a45," +
  "cups;=222a+fe00,curarr;=21b7,curarrm;=293c,curlyeqprec;=22de,curlyeqsucc;=22df,curlyvee;=22ce," +
  "curlywedge;=22cf,curren=a4,curren;=a4,curvearrowleft;=21b6,curvearrowright;=21b7,cuvee;=22ce,cuwed;=22cf," +
  "cwconint;=2232,cwint;=2231,cylcty;=232d,dArr;=21d3,dHar;=2965,dagger;=2020,daleth;=2138,darr;=2193,dash;=2010," +
  "dashv;=22a3,dbkarow;=290f,dblac;=2dd,dcaron;=10f,dcy;=434,dd;=2146,ddagger;=2021,ddarr;=21ca,ddotseq;=2a77," +
  "deg=b0,deg;=b0,delta;=3b4,demptyv;=29b1,dfisht;=297f,dfr;=1d521,dharl;=21c3,dharr;=21c2,diam;=22c4," +
  "diamond;=22c4,diamondsuit;=2666,diams;=2666,die;=a8,digamma;=3dd,disin;=22f2,div;=f7,divide=f7,divide;=f7," +
  "divideontimes;=22c7,divonx;=22c7,djcy;=452,dlcorn;=231e,dlcrop;=230d,dollar;=24,dopf;=1d555,dot;=2d9," +
  "doteq;=2250,doteqdot;=2251,dotminus;=2238,dotplus;=2214,dotsquare;=22a1,doublebarwedge;=2306,downarrow;=2193," +
  "downdownarrows;=21ca,downharpoonleft;=21c3,downharpoonright;=21c2,drbkarow;=2910,drcorn;=231f,drcrop;=230c," +
  "dscr;=1d4b9,dscy;=455,dsol;=29f6,dstrok;=111,dtdot;=22f1,dtri;=25bf,dtrif;=25be,duarr;=21f5,duhar;=296f," +
  "dwangle;=29a6,dzcy;=45f,dzigrarr;=27ff,eDDot;=2a77,eDot;=2251,eacute=e9,eacute;=e9,easter;=2a6e,ecaron;=11b," +
  "ecir;=2256,ecirc=ea,ecirc;=ea,ecolon;=2255,ecy;=44d,edot;=117,ee;=2147,efDot;=2252,efr;=1d522,eg;=2a9a," +
  "egrave=e8,egrave;=e8,egs;=2a96,egsdot;=2a98,el;=2a99,elinters;=23e7,ell;=2113,els;=2a95,elsdot;=2a97," +
  "emacr;=113,empty;=2205,emptyset;=2205,emptyv;=2205,emsp13;=2004,emsp14;=2005,emsp;=2003,eng;=14b,ensp;=2002," +
  "eogon;=119,eopf;=1d556,epar;=22d5,eparsl;=29e3,eplus;=2a71,epsi;=3b5,epsilon;=3b5,epsiv;=3f5,eqcirc;=2256," +
  "eqcolon;=2255,eqsim;=2242,eqslantgtr;=2a96,eqslantless;=2a95,equals;=3d,equest;=225f,equiv;=2261," +
  "equivDD;=2a78,eqvparsl;=29e5,erDot;=2253,erarr;=2971,escr;=212f,esdot;=2250,esim;=2242,eta;=3b7,eth=f0," +
  "eth;=f0,euml=eb,euml;=eb,euro;=20ac,excl;=21,exist;=2203,expectation;=2130,exponentiale;=2147," +
  "fallingdotseq;=2252,fcy;=444,female;=2640,ffilig;=fb03,fflig;=fb00,ffllig;=fb04,ffr;=1d523,filig;=fb01," +
  "fjlig;=66+6a,flat;=266d,fllig;=fb02,fltns;=25b1,fnof;=192,fopf;=1d557,forall;=2200,fork;=22d4,forkv;=2ad9," +
  "fpartint;=2a0d,frac12=bd,frac12;=bd,frac13;=2153,frac14=bc,frac14;=bc,frac15;=2155,frac16;=2159,frac18;=215b," +
  "frac23;=2154,frac25;=2156,frac34=be,frac34;=be,frac35;=2157,frac38;=215c,frac45;=2158,frac56;=215a," +
  "frac58;=215d,frac78;=215e,frasl;=2044,frown;=2322,fscr;=1d4bb,gE;=2267,gEl;=2a8c,gacute;=1f5,gamma;=3b3," +
  "gammad;=3dd,gap;=2a86,gbreve;=11f,gcirc;=11d,gcy;=433,gdot;=121,ge;=2265,gel;=22db,geq;=2265,geqq;=2267," +
  "geqslant;=2a7e,ges;=2a7e,gescc;=2aa9,gesdot;=2a80,gesdoto;=2a82,gesdotol;=2a84,gesl;=22db+fe00,gesles;=2a94," +
  "gfr;=1d524,gg;=226b,ggg;=22d9,gimel;=2137,gjcy;=453,gl;=2277,glE;=2a92,gla;=2aa5,glj;=2aa4,gnE;=2269," +
  "gnap;=2a8a,gnapprox;=2a8a,gne;=2a88,gneq;=2a88,gneqq;=2269,gnsim;=22e7,gopf;=1d558,grave;=60,gscr;=210a," +
  "gsim;=2273,gsime;=2a8e,gsiml;=2a90,gt=3e,gt;=3e,gtcc;=2aa7,gtcir;=2a7a,gtdot;=22d7,gtlPar;=2995,gtquest;=2a7c," +
  "gtrapprox;=2a86,gtrarr;=2978,gtrdot;=22d7,gtreqless;=22db,gtreqqless;=2a8c,gtrless;=2277,gtrsim;=2273," +
  "gvertneqq;=2269+fe00,gvnE;=2269+fe00,hArr;=21d4,hairsp;=200a,half;=bd,hamilt;=210b,hardcy;=44a,harr;=2194," +
  "harrcir;=2948,harrw;=21ad,hbar;=210f,hcirc;=125,hearts;=2665,heartsuit;=2665,hellip;=2026,hercon;=22b9," +
  "hfr;=1d525,hksearow;=2925,hkswarow;=2926,hoarr;=21ff,homtht;=223b,hookleftarrow;=21a9,hookrightarrow;=21aa," +
  "hopf;=1d559,horbar;=2015,hscr;=1d4bd,hslash;=210f,hstrok;=127,hybull;=2043,hyphen;=2010,iacute=ed,iacute;=ed," +
  "ic;=2063,icirc=ee,icirc;=ee,icy;=438,iecy;=435,iexcl=a1,iexcl;=a1,iff;=21d4,ifr;=1d526,igrave=ec,igrave;=ec," +
  "ii;=2148,iiiint;=2a0c,iiint;=222d,iinfin;=29dc,iiota;=2129,ijlig;=133,imacr;=12b,image;=2111,imagline;=2110," +
  "imagpart;=2111,imath;=131,imof;=22b7,imped;=1b5,in;=2208,incare;=2105,infin;=221e,infintie;=29dd,inodot;=131," +
  "int;=222b,intcal;=22ba,integers;=2124,intercal;=22ba,intlarhk;=2a17,intprod;=2a3c,iocy;=451,iogon;=12f," +
  "iopf;=1d55a,iota;=3b9,iprod;=2a3c,iquest=bf,iquest;=bf,iscr;=1d4be,isin;=2208,isinE;=22f9,isindot;=22f5," +
  "isins;=22f4,isinsv;=22f3,isinv;=2208,it;=2062,itilde;=129,iukcy;=456,iuml=ef,iuml;=ef,jcirc;=135,jcy;=439," +
  "jfr;=1d527,jmath;=237,jopf;=1d55b,jscr;=1d4bf,jsercy;=458,jukcy;=454,kappa;=3ba,kappav;=3f0,kcedil;=137," +
  "kcy;=43a,kfr;=1d528,kgreen;=138,khcy;=445,kjcy;=45c,kopf;=1d55c,kscr;=1d4c0,lAarr;=21da,lArr;=21d0," +
  "lAtail;=291b,lBarr;=290e,lE;=2266,lEg;=2a8b,lHar;=2962,lacute;=13a,laemptyv;=29b4,lagran;=2112,lambda;=3bb," +
  "lang;=27e8,langd;=2991,langle;=27e8,lap;=2a85,laquo=ab,laquo;=ab,larr;=2190,larrb;=21e4,larrbfs;=291f," +
  "larrfs;=291d,larrhk;=21a9,larrlp;=21ab,larrpl;=2939,larrsim;=2973,larrtl;=21a2,lat;=2aab,latail;=2919," +
  "late;=2aad,lates;=2aad+fe00,lbarr;=290c,lbbrk;=2772,lbrace;=7b,lbrack;=5b,lbrke;=298b,lbrksld;=298f," +
  "lbrkslu;=298d,lcaron;=13e,lcedil;=13c,lceil;=2308,lcub;=7b,lcy;=43b,ldca;=2936,ldquo;=201c,ldquor;=201e," +
  "ldrdhar;=2967,ldrushar;=294b,ldsh;=21b2,le;=2264,leftarrow;=2190,leftarrowtail;=21a2,leftharpoondown;=21bd," +
  "leftharpoonup;=21bc,leftleftarrows;=21c7,leftrightarrow;=2194,leftrightarrows;=21c6,leftrightharpoons;=21cb," +
  "leftrightsquigarrow;=21ad,leftthreetimes;=22cb,leg;=22da,leq;=2264,leqq;=2266,leqslant;=2a7d,les;=2a7d," +
  "lescc;=2aa8,lesdot;=2a7f,lesdoto;=2a81,lesdotor;=2a83,lesg;=22da+fe00,lesges;=2a93,lessapprox;=2a85," +
  "lessdot;=22d6,lesseqgtr;=22da,lesseqqgtr;=2a8b,lessgtr;=2276,lesssim;=2272,lfisht;=297c,lfloor;=230a," +
  "lfr;=1d529,lg;=2276,lgE;=2a91,lhard;=21bd,lharu;=21bc,lharul;=296a,lhblk;=2584,ljcy;=459,ll;=226a,llarr;=21c7," +
  "llcorner;=231e,llhard;=296b,lltri;=25fa,lmidot;=140,lmoust;=23b0,lmoustache;=23b0,lnE;=2268,lnap;=2a89," +
  "lnapprox;=2a89,lne;=2a87,lneq;=2a87,lneqq;=2268,lnsim;=22e6,loang;=27ec,loarr;=21fd,lobrk;=27e6," +
  "longleftarrow;=27f5,longleftrightarrow;=27f7,longmapsto;=27fc,longrightarrow;=27f6,looparrowleft;=21ab," +
  "looparrowright;=21ac,lopar;=2985,lopf;=1d55d,loplus;=2a2d,lotimes;=2a34,lowast;=2217,lowbar;=5f,loz;=25ca," +
  "lozenge;=25ca,lozf;=29eb,lpar;=28,lparlt;=2993,lrarr;=21c6,lrcorner;=231f,lrhar;=21cb,lrhard;=296d,lrm;=200e," +
  "lrtri;=22bf,lsaquo;=2039,lscr;=1d4c1,lsh;=21b0,lsim;=2272,lsime;=2a8d,lsimg;=2a8f,lsqb;=5b,lsquo;=2018," +
  "lsquor;=201a,lstrok;=142,lt=3c,lt;=3c,ltcc;=2aa6,ltcir;=2a79,ltdot;=22d6,lthree;=22cb,ltimes;=22c9," +
  "ltlarr;=2976,ltquest;=2a7b,ltrPar;=2996,ltri;=25c3,ltrie;=22b4,ltrif;=25c2,lurdshar;=294a,luruhar;=2966," +
  "lvertneqq;=2268+fe00,lvnE;=2268+fe00,mDDot;=223a,macr=af,macr;=af,male;=2642,malt;=2720,maltese;=2720," +
  "map;=21a6,mapsto;=21a6,mapstodown;=21a7,mapstoleft;=21a4,mapstoup;=21a5,marker;=25ae,mcomma;=2a29,mcy;=43c," +
  "mdash;=2014,measuredangle;=2221,mfr;=1d52a,mho;=2127,micro=b5,micro;=b5,mid;=2223,midast;=2a,midcir;=2af0," +
  "middot=b7,middot;=b7,minus;=2212,minusb;=229f,minusd;=2238,minusdu;=2a2a,mlcp;=2adb,mldr;=2026,mnplus;=2213," +
  "models;=22a7,mopf;=1d55e,mp;=2213,mscr;=1d4c2,mstpos;=223e,mu;=3bc,multimap;=22b8,mumap;=22b8,nGg;=22d9+338," +
  "nGt;=226b+20d2,nGtv;=226b+338,nLeftarrow;=21cd,nLeftrightarrow;=21ce,nLl;=22d8+338,nLt;=226a+20d2," +
  "nLtv;=226a+338,nRightarrow;=21cf,nVDash;=22af,nVdash;=22ae,nabla;=2207,nacute;=144,nang;=2220+20d2,nap;=2249," +
  "napE;=2a70+338,napid;=224b+338,napos;=149,napprox;=2249,natur;=266e,natural;=266e,naturals;=2115,nbsp=a0," +
  "nbsp;=a0,nbump;=224e+338,nbumpe;=224f+338,ncap;=2a43,ncaron;=148,ncedil;=146,ncong;=2247,ncongdot;=2a6d+338," +
  "ncup;=2a42,ncy;=43d,ndash;=2013,ne;=2260,neArr;=21d7,nearhk;=2924,nearr;=2197,nearrow;=2197,nedot;=2250+338," +
  "nequiv;=2262,nesear;=2928,nesim;=2242+338,nexist;=2204,nexists;=2204,nfr;=1d52b,ngE;=2267+338,nge;=2271," +
  "ngeq;=2271,ngeqq;=2267+338,ngeqslant;=2a7e+338,nges;=2a7e+338,ngsim;=2275,ngt;=226f,ngtr;=226f,nhArr;=21ce," +
  "nharr;=21ae,nhpar;=2af2,ni;=220b,nis;=22fc,nisd;=22fa,niv;=220b,njcy;=45a,nlArr;=21cd,nlE;=2266+338," +
  "nlarr;=219a,nldr;=2025,nle;=2270,nleftarrow;=219a,nleftrightarrow;=21ae,nleq;=2270,nleqq;=2266+338," +
  "nleqslant;=2a7d+338,nles;=2a7d+338,nless;=226e,nlsim;=2274,nlt;=226e,nltri;=22ea,nltrie;=22ec,nmid;=2224," +
  "nopf;=1d55f,not=ac,not;=ac,notin;=2209,notinE;=22f9+338,notindot;=22f5+338,notinva;=2209,notinvb;=22f7," +
  "notinvc;=22f6,notni;=220c,notniva;=220c,notnivb;=22fe,notnivc;=22fd,npar;=2226,nparallel;=2226," +
  "nparsl;=2afd+20e5,npart;=2202+338,npolint;=2a14,npr;=2280,nprcue;=22e0,npre;=2aaf+338,nprec;=2280," +
  "npreceq;=2aaf+338,nrArr;=21cf,nrarr;=219b,nrarrc;=2933+338,nrarrw;=219d+338,nrightarrow;=219b,nrtri;=22eb," +
  "nrtrie;=22ed,nsc;=2281,nsccue;=22e1,nsce;=2ab0+338,nscr;=1d4c3,nshortmid;=2224,nshortparallel;=2226," +
  "nsim;=2241,nsime;=2244,nsimeq;=2244,nsmid;=2224,nspar;=2226,nsqsube;=22e2,nsqsupe;=22e3,nsub;=2284," +
  "nsubE;=2ac5+338,nsube;=2288,nsubset;=2282+20d2,nsubseteq;=2288,nsubseteqq;=2ac5+338,nsucc;=2281," +
  "nsucceq;=2ab0+338,nsup;=2285,nsupE;=2ac6+338,nsupe;=2289,nsupset;=2283+20d2,nsupseteq;=2289," +
  "nsupseteqq;=2ac6+338,ntgl;=2279,ntilde=f1,ntilde;=f1,ntlg;=2278,ntriangleleft;=22ea,ntrianglelefteq;=22ec," +
  "ntriangleright;=22eb,ntrianglerighteq;=22ed,nu;=3bd,num;=23,numero;=2116,numsp;=2007,nvDash;=22ad," +
  "nvHarr;=2904,nvap;=224d+20d2,nvdash;=22ac,nvge;=2265+20d2,nvgt;=3e+20d2,nvinfin;=29de,nvlArr;=2902," +
  "nvle;=2264+20d2,nvlt;=3c+20d2,nvltrie;=22b4+20d2,nvrArr;=2903,nvrtrie;=22b5+20d2,nvsim;=223c+20d2,nwArr;=21d6," +
  "nwarhk;=2923,nwarr;=2196,nwarrow;=2196,nwnear;=2927,oS;=24c8,oacute=f3,oacute;=f3,oast;=229b,ocir;=229a," +
  "ocirc=f4,ocirc;=f4,ocy;=43e,odash;=229d,odblac;=151,odiv;=2a38,odot;=2299,odsold;=29bc,oelig;=153,ofcir;=29bf," +
  "ofr;=1d52c,ogon;=2db,ograve=f2,ograve;=f2,ogt;=29c1,ohbar;=29b5,ohm;=3a9,oint;=222e,olarr;=21ba,olcir;=29be," +
  "olcross;=29bb,oline;=203e,olt;=29c0,omacr;=14d,omega;=3c9,omicron;=3bf,omid;=29b6,ominus;=2296,oopf;=1d560," +
  "opar;=29b7,operp;=29b9,oplus;=2295,or;=2228,orarr;=21bb,ord;=2a5d,order;=2134,orderof;=2134,ordf=aa,ordf;=aa," +
  "ordm=ba,ordm;=ba,origof;=22b6,oror;=2a56,orslope;=2a57,orv;=2a5b,oscr;=2134,oslash=f8,oslash;=f8,osol;=2298," +
  "otilde=f5,otilde;=f5,otimes;=2297,otimesas;=2a36,ouml=f6,ouml;=f6,ovbar;=233d,par;=2225,para=b6,para;=b6," +
  "parallel;=2225,parsim;=2af3,parsl;=2afd,part;=2202,pcy;=43f,percnt;=25,period;=2e,permil;=2030,perp;=22a5," +
  "pertenk;=2031,pfr;=1d52d,phi;=3c6,phiv;=3d5,phmmat;=2133,phone;=260e,pi;=3c0,pitchfork;=22d4,piv;=3d6," +
  "planck;=210f,planckh;=210e,plankv;=210f,plus;=2b,plusacir;=2a23,plusb;=229e,pluscir;=2a22,plusdo;=2214," +
  "plusdu;=2a25,pluse;=2a72,plusmn=b1,plusmn;=b1,plussim;=2a26,plustwo;=2a27,pm;=b1,pointint;=2a15,popf;=1d561," +
  "pound=a3,pound;=a3,pr;=227a,prE;=2ab3,prap;=2ab7,prcue;=227c,pre;=2aaf,prec;=227a,precapprox;=2ab7," +
  "preccurlyeq;=227c,preceq;=2aaf,precnapprox;=2ab9,precneqq;=2ab5,precnsim;=22e8,precsim;=227e,prime;=2032," +
  "primes;=2119,prnE;=2ab5,prnap;=2ab9,prnsim;=22e8,prod;=220f,profalar;=232e,profline;=2312,profsurf;=2313," +
  "prop;=221d,propto;=221d,prsim;=227e,prurel;=22b0,pscr;=1d4c5,psi;=3c8,puncsp;=2008,qfr;=1d52e,qint;=2a0c," +
  "qopf;=1d562,qprime;=2057,qscr;=1d4c6,quaternions;=210d,quatint;=2a16,quest;=3f,questeq;=225f,quot=22,quot;=22," +
  "rAarr;=21db,rArr;=21d2,rAtail;=291c,rBarr;=290f,rHar;=2964,race;=223d+331,racute;=155,radic;=221a," +
  "raemptyv;=29b3,rang;=27e9,rangd;=2992,range;=29a5,rangle;=27e9,raquo=bb,raquo;=bb,rarr;=2192,rarrap;=2975," +
  "rarrb;=21e5,rarrbfs;=2920,rarrc;=2933,rarrfs;=291e,rarrhk;=21aa,rarrlp;=21ac,rarrpl;=2945,rarrsim;=2974," +
  "rarrtl;=21a3,rarrw;=219d,ratail;=291a,ratio;=2236,rationals;=211a,rbarr;=290d,rbbrk;=2773,rbrace;=7d," +
  "rbrack;=5d,rbrke;=298c,rbrksld;=298e,rbrkslu;=2990,rcaron;=159,rcedil;=157,rceil;=2309,rcub;=7d,rcy;=440," +
  "rdca;=2937,rdldhar;=2969,rdquo;=201d,rdquor;=201d,rdsh;=21b3,real;=211c,realine;=211b,realpart;=211c," +
  "reals;=211d,rect;=25ad,reg=ae,reg;=ae,rfisht;=297d,rfloor;=230b,rfr;=1d52f,rhard;=21c1,rharu;=21c0," +
  "rharul;=296c,rho;=3c1,rhov;=3f1,rightarrow;=2192,rightarrowtail;=21a3,rightharpoondown;=21c1," +
  "rightharpoonup;=21c0,rightleftarrows;=21c4,rightleftharpoons;=21cc,rightrightarrows;=21c9," +
  "rightsquigarrow;=219d,rightthreetimes;=22cc,ring;=2da,risingdotseq;=2253,rlarr;=21c4,rlhar;=21cc,rlm;=200f," +
  "rmoust;=23b1,rmoustache;=23b1,rnmid;=2aee,roang;=27ed,roarr;=21fe,robrk;=27e7,ropar;=2986,ropf;=1d563," +
  "roplus;=2a2e,rotimes;=2a35,rpar;=29,rpargt;=2994,rppolint;=2a12,rrarr;=21c9,rsaquo;=203a,rscr;=1d4c7," +
  "rsh;=21b1,rsqb;=5d,rsquo;=2019,rsquor;=2019,rthree;=22cc,rtimes;=22ca,rtri;=25b9,rtrie;=22b5,rtrif;=25b8," +
  "rtriltri;=29ce,ruluhar;=2968,rx;=211e,sacute;=15b,sbquo;=201a,sc;=227b,scE;=2ab4,scap;=2ab8,scaron;=161," +
  "sccue;=227d,sce;=2ab0,scedil;=15f,scirc;=15d,scnE;=2ab6,scnap;=2aba,scnsim;=22e9,scpolint;=2a13,scsim;=227f," +
  "scy;=441,sdot;=22c5,sdotb;=22a1,sdote;=2a66,seArr;=21d8,searhk;=2925,searr;=2198,searrow;=2198,sect=a7," +
  "sect;=a7,semi;=3b,seswar;=2929,setminus;=2216,setmn;=2216,sext;=2736,sfr;=1d530,sfrown;=2322,sharp;=266f," +
  "shchcy;=449,shcy;=448,shortmid;=2223,shortparallel;=2225,shy=ad,shy;=ad,sigma;=3c3,sigmaf;=3c2,sigmav;=3c2," +
  "sim;=223c,simdot;=2a6a,sime;=2243,simeq;=2243,simg;=2a9e,simgE;=2aa0,siml;=2a9d,simlE;=2a9f,simne;=2246," +
  "simplus;=2a24,simrarr;=2972,slarr;=2190,smallsetminus;=2216,smashp;=2a33,smeparsl;=29e4,smid;=2223," +
  "smile;=2323,smt;=2aaa,smte;=2aac,smtes;=2aac+fe00,softcy;=44c,sol;=2f,solb;=29c4,solbar;=233f,sopf;=1d564," +
  "spades;=2660,spadesuit;=2660,spar;=2225,sqcap;=2293,sqcaps;=2293+fe00,sqcup;=2294,sqcups;=2294+fe00," +
  "sqsub;=228f,sqsube;=2291,sqsubset;=228f,sqsubseteq;=2291,sqsup;=2290,sqsupe;=2292,sqsupset;=2290," +
  "sqsupseteq;=2292,squ;=25a1,square;=25a1,squarf;=25aa,squf;=25aa,srarr;=2192,sscr;=1d4c8,ssetmn;=2216," +
  "ssmile;=2323,sstarf;=22c6,star;=2606,starf;=2605,straightepsilon;=3f5,straightphi;=3d5,strns;=af,sub;=2282," +
  "subE;=2ac5,subdot;=2abd,sube;=2286,subedot;=2ac3,submult;=2ac1,subnE;=2acb,subne;=228a,subplus;=2abf," +
  "subrarr;=2979,subset;=2282,subseteq;=2286,subseteqq;=2ac5,subsetneq;=228a,subsetneqq;=2acb,subsim;=2ac7," +
  "subsub;=2ad5,subsup;=2ad3,succ;=227b,succapprox;=2ab8,succcurlyeq;=227d,succeq;=2ab0,succnapprox;=2aba," +
  "succneqq;=2ab6,succnsim;=22e9,succsim;=227f,sum;=2211,sung;=266a,sup1=b9,sup1;=b9,sup2=b2,sup2;=b2,sup3=b3," +
  "sup3;=b3,sup;=2283,supE;=2ac6,supdot;=2abe,supdsub;=2ad8,supe;=2287,supedot;=2ac4,suphsol;=27c9,suphsub;=2ad7," +
  "suplarr;=297b,supmult;=2ac2,supnE;=2acc,supne;=228b,supplus;=2ac0,supset;=2283,supseteq;=2287,supseteqq;=2ac6," +
  "supsetneq;=228b,supsetneqq;=2acc,supsim;=2ac8,supsub;=2ad4,supsup;=2ad6,swArr;=21d9,swarhk;=2926,swarr;=2199," +
  "swarrow;=2199,swnwar;=292a,szlig=df,szlig;=df,target;=2316,tau;=3c4,tbrk;=23b4,tcaron;=165,tcedil;=163," +
  "tcy;=442,tdot;=20db,telrec;=2315,tfr;=1d531,there4;=2234,therefore;=2234,theta;=3b8,thetasym;=3d1,thetav;=3d1," +
  "thickapprox;=2248,thicksim;=223c,thinsp;=2009,thkap;=2248,thksim;=223c,thorn=fe,thorn;=fe,tilde;=2dc,times=d7," +
  "times;=d7,timesb;=22a0,timesbar;=2a31,timesd;=2a30,tint;=222d,toea;=2928,top;=22a4,topbot;=2336,topcir;=2af1," +
  "topf;=1d565,topfork;=2ada,tosa;=2929,tprime;=2034,trade;=2122,triangle;=25b5,triangledown;=25bf," +
  "triangleleft;=25c3,trianglelefteq;=22b4,triangleq;=225c,triangleright;=25b9,trianglerighteq;=22b5," +
  "tridot;=25ec,trie;=225c,triminus;=2a3a,triplus;=2a39,trisb;=29cd,tritime;=2a3b,trpezium;=23e2,tscr;=1d4c9," +
  "tscy;=446,tshcy;=45b,tstrok;=167,twixt;=226c,twoheadleftarrow;=219e,twoheadrightarrow;=21a0,uArr;=21d1," +
  "uHar;=2963,uacute=fa,uacute;=fa,uarr;=2191,ubrcy;=45e,ubreve;=16d,ucirc=fb,ucirc;=fb,ucy;=443,udarr;=21c5," +
  "udblac;=171,udhar;=296e,ufisht;=297e,ufr;=1d532,ugrave=f9,ugrave;=f9,uharl;=21bf,uharr;=21be,uhblk;=2580," +
  "ulcorn;=231c,ulcorner;=231c,ulcrop;=230f,ultri;=25f8,umacr;=16b,uml=a8,uml;=a8,uogon;=173,uopf;=1d566," +
  "uparrow;=2191,updownarrow;=2195,upharpoonleft;=21bf,upharpoonright;=21be,uplus;=228e,upsi;=3c5,upsih;=3d2," +
  "upsilon;=3c5,upuparrows;=21c8,urcorn;=231d,urcorner;=231d,urcrop;=230e,uring;=16f,urtri;=25f9,uscr;=1d4ca," +
  "utdot;=22f0,utilde;=169,utri;=25b5,utrif;=25b4,uuarr;=21c8,uuml=fc,uuml;=fc,uwangle;=29a7,vArr;=21d5," +
  "vBar;=2ae8,vBarv;=2ae9,vDash;=22a8,vangrt;=299c,varepsilon;=3f5,varkappa;=3f0,varnothing;=2205,varphi;=3d5," +
  "varpi;=3d6,varpropto;=221d,varr;=2195,varrho;=3f1,varsigma;=3c2,varsubsetneq;=228a+fe00," +
  "varsubsetneqq;=2acb+fe00,varsupsetneq;=228b+fe00,varsupsetneqq;=2acc+fe00,vartheta;=3d1,vartriangleleft;=22b2," +
  "vartriangleright;=22b3,vcy;=432,vdash;=22a2,vee;=2228,veebar;=22bb,veeeq;=225a,vellip;=22ee,verbar;=7c," +
  "vert;=7c,vfr;=1d533,vltri;=22b2,vnsub;=2282+20d2,vnsup;=2283+20d2,vopf;=1d567,vprop;=221d,vrtri;=22b3," +
  "vscr;=1d4cb,vsubnE;=2acb+fe00,vsubne;=228a+fe00,vsupnE;=2acc+fe00,vsupne;=228b+fe00,vzigzag;=299a,wcirc;=175," +
  "wedbar;=2a5f,wedge;=2227,wedgeq;=2259,weierp;=2118,wfr;=1d534,wopf;=1d568,wp;=2118,wr;=2240,wreath;=2240," +
  "wscr;=1d4cc,xcap;=22c2,xcirc;=25ef,xcup;=22c3,xdtri;=25bd,xfr;=1d535,xhArr;=27fa,xharr;=27f7,xi;=3be," +
  "xlArr;=27f8,xlarr;=27f5,xmap;=27fc,xnis;=22fb,xodot;=2a00,xopf;=1d569,xoplus;=2a01,xotime;=2a02,xrArr;=27f9," +
  "xrarr;=27f6,xscr;=1d4cd,xsqcup;=2a06,xuplus;=2a04,xutri;=25b3,xvee;=22c1,xwedge;=22c0,yacute=fd,yacute;=fd," +
  "yacy;=44f,ycirc;=177,ycy;=44b,yen=a5,yen;=a5,yfr;=1d536,yicy;=457,yopf;=1d56a,yscr;=1d4ce,yucy;=44e,yuml=ff," +
  "yuml;=ff,zacute;=17a,zcaron;=17e,zcy;=437,zdot;=17c,zeetrf;=2128,zeta;=3b6,zfr;=1d537,zhcy;=436,zigrarr;=21dd," +
  "zopf;=1d56b,zscr;=1d4cf,zwj;=200d,zwnj;=200c,");
let HTML5 = null;
export function html5Table() {
  if (!HTML5) {
    HTML5 = new Map(HTML5_TABLE.split(",").filter(Boolean).map((x) => {
      const i = x.indexOf("=");
      return [x.slice(0, i), String.fromCodePoint(...x.slice(i + 1).split("+").map((h) => parseInt(h, 16)))];
    }));
  }
  return HTML5;
}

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

// Whether a file is an executable whose header checks out, as filetypes.py has it: a PE whose DOS header points to
// its signature "PE\0\0", or an ELF whose identification bytes give a class and a byte order of 1 or 2, and version 1.
export function executable(kind, head) {
  if (kind === "pe" && head.length >= 0x40) {
    const at = (head[0x3c] | (head[0x3d] << 8) | (head[0x3e] << 16) | (head[0x3f] << 24)) >>> 0;
    return at + 4 <= head.length && head[at] === 0x50 && head[at + 1] === 0x45 && head[at + 2] === 0 && head[at + 3] === 0;
  }
  return kind === "elf" && head.length >= 7 && (head[4] === 1 || head[4] === 2) && (head[5] === 1 || head[5] === 2) &&
    head[6] === 1;
}

const BINARY_SIGNATURES = [[0xfe, 0xed, 0xfa, 0xce], [0xfe, 0xed, 0xfa, 0xcf], [0xce, 0xfa, 0xed, 0xfe],
  [0xcf, 0xfa, 0xed, 0xfe], [0xca, 0xfe, 0xba, 0xbe], [0x00, 0x61, 0x73, 0x6d],
  [0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a], [0xff, 0xd8, 0xff], [0x49, 0x49, 0x2a, 0x00], [0x4d, 0x4d, 0x00, 0x2a],
  [0x00, 0x00, 0x01, 0x00]];
const NETPBM_SPACE = [0x20, 0x09, 0x0d, 0x0a];
const DIB_HEADERS = new Set([12, 40, 52, 56, 64, 108, 124]);   // the sizes of a BMP's information header
const ascii = (str) => Array.from(str, (c) => c.charCodeAt(0));

// Whether a file starts as a program or an image of a known format, as filetypes.py's binary_format has it: by a
// signature no text starts with, by the first line of an XPM image or an ImageMagick pixel list, or by a header that
// checks out after one a text can start with, such as "MZ", "BM", "GIF89a" or "P5". Such a file gets no prose layer:
// its tables, palettes, pixels and metadata are no words of its own (eighth to eleventh reviews).
export function binaryFormat(head) {
  if (BINARY_SIGNATURES.some((sig) => startsWith(head, sig))) return true;
  if (startsWith(head, [0x4d, 0x5a])) return executable("pe", head);
  if (startsWith(head, [0x7f, 0x45, 0x4c, 0x46])) return executable("elf", head);
  if (startsWith(head, ascii("XEX2"))) return head.length >= 16 && head[12] === 0 && head[13] === 0 && head[14] === 0 &&
    head[15] === 0;
  if (startsWith(head, ascii("dex\n"))) {
    return head.length >= 8 && [4, 5, 6].every((i) => head[i] >= 0x30 && head[i] <= 0x39) && head[7] === 0;
  }
  if ((startsWith(head, ascii("GIF87a")) || startsWith(head, ascii("GIF89a"))) && head.length >= 13) {
    let at = 13 + (head[10] & 0x80 ? 3 << ((head[10] & 7) + 1) : 0);   // after the global colour table
    if (head[at] === 0x21) return [0x01, 0xf9, 0xfe, 0xff].includes(head[at + 1]);   // an extension, by its label
    if (head[at] === 0x2c && head.length > at + 9) {   // an image: its LZW minimum code size
      at += 10 + (head[at + 9] & 0x80 ? 3 << ((head[at + 9] & 7) + 1) : 0);
      return head.length > at && head[at] >= 2 && head[at] <= 8;
    }
    return false;
  }
  if (startsWith(head, ascii("BM"))) {
    const size = (head[14] | (head[15] << 8) | (head[16] << 16) | (head[17] << 24)) >>> 0;
    return head.length >= 18 && DIB_HEADERS.has(size);
  }
  if (startsWith(head, ascii("RIFF")) && startsWith(head, ascii("WEBP"), 8)) {
    return ["VP8 ", "VP8L", "VP8X"].some((sig) => startsWith(head, ascii(sig), 12));
  }
  if (startsWith(head, ascii("DDS "))) return startsWith(head, [0x7c, 0x00, 0x00, 0x00], 4);
  if (head.length >= 2 && head[0] === 0x50 && head[1] >= 0x34 && head[1] <= 0x37) return netpbm(head);
  return ["/* XPM */", "! XPM2", "# ImageMagick pixel enumeration:"].some((line) => startsWith(head, ascii(line)));
}

// A binary Netpbm image, as filetypes.py's _netpbm has it: P4 to P6 with two numbers (P4) or three after white space
// and comments, and white space after the last, or P7 with white space after it and a line ENDHDR (tenth review).
// The plain ones, P1 to P3, write pixels as numbers, which give no prose feature (eleventh review).
function netpbm(head) {
  const n = head.length;
  if (head[1] === 0x37) {
    if (n < 3 || !NETPBM_SPACE.includes(head[2])) return false;
    const want = ascii("\nENDHDR\n");
    for (let i = 0; i + want.length <= n; i++) if (startsWith(head, want, i)) return true;
    return false;
  }
  let at = 2;
  const count = head[1] === 0x34 ? 2 : 3;
  for (let k = 0; k < count; k++) {
    const start = at;
    while (at < n && (NETPBM_SPACE.includes(head[at]) || head[at] === 0x23)) {
      if (head[at] === 0x23) {
        while (at < n && head[at] !== 0x0d && head[at] !== 0x0a) at++;
      } else {
        at++;
      }
    }
    if (at === start) return false;
    const digits = at;
    while (at < n && head[at] >= 0x30 && head[at] <= 0x39) at++;
    if (at === digits) return false;
  }
  return at < n && NETPBM_SPACE.includes(head[at]);
}

// Whether a file gets the prose layer, given its first 64 KiB, as filetypes.py has it: any file but code, of kind
// code or with a name of code (codeByName), and a program or an image whose format checks out, if its start reads as
// text.
export function readsAsText(kind, head, name = "") {
  if (kind === "code" || codeByName(name)) return false;
  return !binaryFormat(head) && textStart(head, isMarkup(name, head));
}

// Code by its name, for the prose layer, as filetypes.py's code_by_name has it: an extension of code, of a build
// file or of generated data, or the name of one, or a name that starts with one of NOT_PROSE_PREFIXES, case aside.
// A name that ends with ".in", as a template of a file does, counts as the name with each last ".in" taken off,
// while more than ".in" is left. A loop, so no name runs deep (thirteenth review), that moves an end, so it takes
// time in proportion to the name (fourteenth review).
export function codeByName(name) {
  let base = name.split("/").pop().toLowerCase();
  let end = base.length;
  while (end > 3 && base.endsWith(".in", end)) end -= 3;
  base = base.slice(0, end);
  const dot = base.lastIndexOf(".");
  const e = dot > 0 ? base.slice(dot) : "";
  return CODE_EXTENSIONS.has(e) || NOT_PROSE_EXTENSIONS.has(e) || NOT_PROSE_NAMES.has(base) ||
    NOT_PROSE_PREFIXES.some((p) => base.startsWith(p));
}

// UTF-16 as the Encoding Standard decodes it: a code unit that is no part of a surrogate pair gives U+FFFD, and an
// odd last byte too. Big-endian bytes are swapped and read as little-endian, which needs no other decoder.
const UTF16LE = new TextDecoder("utf-16le", { ignoreBOM: true });
export function utf16Units(bytes, big) {
  if (!big) return UTF16LE.decode(bytes);
  const swapped = new Uint8Array(bytes.length);
  for (let i = 0; i + 1 < bytes.length; i += 2) {
    swapped[i] = bytes[i + 1];
    swapped[i + 1] = bytes[i];
  }
  if (bytes.length & 1) swapped[bytes.length - 1] = bytes[bytes.length - 1];
  return UTF16LE.decode(swapped);
}

// The length of the well-formed UTF-8 sequence that starts at i (the Unicode Standard, Table 3-7), or 0 if none does.
function utf8Length(bytes, i) {
  const n = bytes.length, b = bytes[i];
  const cont = (k) => i + k < n && (bytes[i + k] & 0xc0) === 0x80;
  if (b < 0x80) return 1;
  if (b >= 0xc2 && b <= 0xdf) return cont(1) ? 2 : 0;
  if (b >= 0xe0 && b <= 0xef) {
    const lo = b === 0xe0 ? 0xa0 : 0x80, hi = b === 0xed ? 0x9f : 0xbf;
    return i + 1 < n && bytes[i + 1] >= lo && bytes[i + 1] <= hi && cont(2) ? 3 : 0;
  }
  if (b >= 0xf0 && b <= 0xf4) {
    const lo = b === 0xf0 ? 0x90 : 0x80, hi = b === 0xf4 ? 0x8f : 0xbf;
    return i + 1 < n && bytes[i + 1] >= lo && bytes[i + 1] <= hi && cont(2) && cont(3) ? 4 : 0;
  }
  return 0;
}

// Whether a file's start reads as text, as filetypes.py's text_start has it: at least 95% of its first 8 KiB are
// text. After a UTF-16 byte order mark, or in markup that starts with "<?x" in UTF-16, its characters but NUL count,
// and controls, U+FFFD, private use characters and noncharacters are not text, so random bytes after a mark do not
// read as text (tenth and eleventh reviews). Without
// a NUL in the first 64 KiB, any 8-bit encoding passes, as isText has it. With NULs, they must be at most 1% of the
// first 64 KiB, or all at even or all at odd places, as in UTF-16 without its mark, and then they are left out and
// only ASCII text and well-formed UTF-8 count: NUL bytes are the mark of binary data (ninth review).
export function textStart(head, markup = false) {
  const bom = head.length >= 2 && ((head[0] === 0xff && head[1] === 0xfe) || (head[0] === 0xfe && head[1] === 0xff));
  if (bom || (markup && UTF16_XML.some((sig) => startsWith(head, sig)))) {
    const mark = bom ? 2 : 0;
    let n = 0, bad = 0;
    for (const ch of utf16Units(head.subarray(mark, mark + 8192), head[0] === 0xfe || head[0] === 0x00)) {
      const c = ch.codePointAt(0);
      if (c === 0) continue;
      n++;
      if ((c < 0x20 && c !== 9 && c !== 10 && c !== 13) || (c >= 0x7f && c <= 0x9f) || c === 0xfffd ||
          (c >= 0xe000 && c <= 0xf8ff) || c >= 0xf0000 || (c >= 0xfdd0 && c <= 0xfdef) ||
          (c & 0xfffe) === 0xfffe) bad++;
    }
    return n > 0 && 20 * bad <= n;
  }
  let nuls = 0, even = 0;
  for (let i = 0; i < head.length; i++) {
    if (head[i] === 0) {
      nuls++;
      if (!(i & 1)) even++;
    }
  }
  if (nuls === 0) return head.length > 0 && isText(head);
  if (100 * nuls > head.length && even !== nuls && even !== 0) return false;   // many, and not as in UTF-16
  const sample = head.filter((b) => b !== 0).subarray(0, 8192);
  let bad = 0;
  for (let i = 0; i < sample.length;) {
    const b = sample[i], len = utf8Length(sample, i);
    if (len === 0) {
      bad++;
      i++;
    } else {
      if ((b < 0x20 && b !== 9 && b !== 10 && b !== 13) || b === 0x7f) bad++;
      i += len;
    }
  }
  return sample.length > 0 && 20 * bad <= sample.length;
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

// As Python's: spaces collapsed and trimmed, then the first MAX_LEN characters. Its input is printable ASCII, where
// space is the only white space. A loop, so a run of megabytes costs no more than its first MAX_LEN characters.
export function normalize(raw) {
  let s = "", gap = false;
  for (let i = 0; i < raw.length && s.length <= MAX_LEN; i++) {
    const c = raw.charCodeAt(i);
    if (c === 32 || (c >= 9 && c <= 13)) { gap = s.length > 0; continue; }
    if (gap) { s += " "; gap = false; }
    s += raw[i];
  }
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

// The matches of Python's regular expressions, found by loops: a regular expression over a run of megabytes can
// exhaust the stack here.
// [\x20-\x7e]{6,}
function* asciiRuns(text) {
  let start = -1;
  for (let i = 0; i <= text.length; i++) {
    const c = i < text.length ? text.charCodeAt(i) : -1;
    if (c >= 0x20 && c <= 0x7e) {
      if (start < 0) start = i;
    } else if (start >= 0) {
      if (i - start >= 6) yield text.slice(start, i);
      start = -1;
    }
  }
}

// (?:[\x20-\x7e]\x00){6,}, its printable characters
function* utf16Runs(text) {
  for (let i = 0; i + 1 < text.length;) {
    let j = i;
    while (j + 1 < text.length) {
      const c = text.charCodeAt(j);
      if (c >= 0x20 && c <= 0x7e && text.charCodeAt(j + 1) === 0) j += 2;
      else break;
    }
    if (j - i >= 12) {
      let run = "";
      for (let x = i; x < j; x += 2) run += text[x];
      yield run;
      i = j;
    } else {
      i++;
    }
  }
}

// "((?:[^"\\]|\\.){4,})", its group, in a run of printable ASCII, as Python's strings.literals finds it. Each part
// has one reading, so a try either ends at an unescaped quote or fails. A try that ends at a quote too soon is
// followed by a try from that quote, and one that reaches the end of the run ends the search: a try from any later
// quote would read the same parts. So the time grows in step with the run.
function* literals(run) {
  for (let i = run.indexOf('"'); i >= 0;) {
    let j = i + 1, count = 0, end = -1;
    while (j < run.length) {
      const c = run.charCodeAt(j);
      if (c === 34) { end = j; break; }
      if (c === 92) {
        if (j + 1 >= run.length) break;
        j += 2;
      } else {
        j++;
      }
      count++;
    }
    if (end < 0) return;
    if (count >= 4) {
      yield run.slice(i + 1, end);
      i = run.indexOf('"', end + 1);
    } else {
      i = end;
    }
  }
}

export function extractStrings(bytes, { isCode, isText: textFile }) {
  const text = latin1(bytes);
  const feats = new Set();
  for (const run of asciiRuns(text)) {
    if (run.includes('"')) {
      for (const lit of literals(run)) {
        for (const piece of lit.split(ESCAPE)) {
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
    for (const run of utf16Runs(text)) {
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

// SHA-256 (FIPS 180-4) computed here, for the many short messages of the strings and prose layers: an await for
// each would cost more than the hash. Returns the first 8 bytes as hex, as every layer keeps them.
const K256 = new Uint32Array([
  0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
  0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
  0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
  0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
  0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
  0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
  0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
  0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2]);
const SHA_W = new Uint32Array(64);

export function sha256Prefix8(bytes) {
  const n = bytes.length;
  const blocks = Math.ceil((n + 9) / 64);
  const padded = new Uint8Array(blocks * 64);
  padded.set(bytes, 0);
  padded[n] = 0x80;
  const bits = n * 8;
  for (let i = 0; i < 6; i++) padded[padded.length - 1 - i] = Math.floor(bits / 2 ** (8 * i)) & 0xff;
  let h0 = 0x6a09e667, h1 = 0xbb67ae85, h2 = 0x3c6ef372, h3 = 0xa54ff53a;
  let h4 = 0x510e527f, h5 = 0x9b05688c, h6 = 0x1f83d9ab, h7 = 0x5be0cd19;
  const w = SHA_W;
  for (let off = 0; off < padded.length; off += 64) {
    for (let i = 0; i < 16; i++) {
      const j = off + 4 * i;
      w[i] = (padded[j] << 24) | (padded[j + 1] << 16) | (padded[j + 2] << 8) | padded[j + 3];
    }
    for (let i = 16; i < 64; i++) {
      const x = w[i - 15], y = w[i - 2];
      const s0 = ((x >>> 7) | (x << 25)) ^ ((x >>> 18) | (x << 14)) ^ (x >>> 3);
      const s1 = ((y >>> 17) | (y << 15)) ^ ((y >>> 19) | (y << 13)) ^ (y >>> 10);
      w[i] = (w[i - 16] + s0 + w[i - 7] + s1) | 0;
    }
    let a = h0, b = h1, c = h2, d = h3, e = h4, f = h5, g = h6, h = h7;
    for (let i = 0; i < 64; i++) {
      const S1 = ((e >>> 6) | (e << 26)) ^ ((e >>> 11) | (e << 21)) ^ ((e >>> 25) | (e << 7));
      const t1 = (h + S1 + ((e & f) ^ (~e & g)) + K256[i] + w[i]) | 0;
      const S0 = ((a >>> 2) | (a << 30)) ^ ((a >>> 13) | (a << 19)) ^ ((a >>> 22) | (a << 10));
      const t2 = (S0 + ((a & b) ^ (a & c) ^ (b & c))) | 0;
      h = g; g = f; f = e; e = (d + t1) | 0; d = c; c = b; b = a; a = (t1 + t2) | 0;
    }
    h0 = (h0 + a) | 0; h1 = (h1 + b) | 0; h2 = (h2 + c) | 0; h3 = (h3 + d) | 0;
    h4 = (h4 + e) | 0; h5 = (h5 + f) | 0; h6 = (h6 + g) | 0; h7 = (h7 + h) | 0;
  }
  return (h0 >>> 0).toString(16).padStart(8, "0") + (h1 >>> 0).toString(16).padStart(8, "0");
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
  return sha256Prefix8(buf);
}

function keep(hexHash, s) {
  if (s <= 0) return true;
  if (s <= 32) return parseInt(hexHash.slice(0, 8), 16) >>> (32 - s) === 0;   // the top s bits, without a BigInt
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

// UTF-8, and each byte that is no part of a valid UTF-8 sequence as the Latin-1 character of that byte, as
// prose.py reads it with Python's surrogateescape. So no bytes put into a text change how the rest of it reads.
const UTF8 = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true });
export function decodeText(bytes) {
  try {
    return UTF8.decode(bytes);
  } catch {
    // some bytes are not UTF-8: read each sequence by hand
  }
  const n = bytes.length;
  const units = new Uint16Array(n);
  let o = 0;
  for (let i = 0; i < n;) {
    const b = bytes[i];
    let cp = -1, len = 1;
    const cont = (k) => i + k < n && (bytes[i + k] & 0xc0) === 0x80;
    if (b < 0x80) {
      cp = b;
    } else if (b >= 0xc2 && b <= 0xdf) {
      if (cont(1)) { cp = ((b & 0x1f) << 6) | (bytes[i + 1] & 0x3f); len = 2; }
    } else if (b >= 0xe0 && b <= 0xef) {
      const lo = b === 0xe0 ? 0xa0 : 0x80, hi = b === 0xed ? 0x9f : 0xbf;
      if (i + 1 < n && bytes[i + 1] >= lo && bytes[i + 1] <= hi && cont(2)) {
        cp = ((b & 0x0f) << 12) | ((bytes[i + 1] & 0x3f) << 6) | (bytes[i + 2] & 0x3f);
        len = 3;
      }
    } else if (b >= 0xf0 && b <= 0xf4) {
      const lo = b === 0xf0 ? 0x90 : 0x80, hi = b === 0xf4 ? 0x8f : 0xbf;
      if (i + 1 < n && bytes[i + 1] >= lo && bytes[i + 1] <= hi && cont(2) && cont(3)) {
        cp = ((b & 0x07) << 18) | ((bytes[i + 1] & 0x3f) << 12) | ((bytes[i + 2] & 0x3f) << 6) | (bytes[i + 3] & 0x3f);
        len = 4;
      }
    }
    if (cp < 0) {
      units[o++] = b;   // no part of a valid sequence: its Latin-1 character
    } else if (cp < 0x10000) {
      units[o++] = cp;
    } else {
      units[o++] = 0xd800 + ((cp - 0x10000) >> 10);
      units[o++] = 0xdc00 + ((cp - 0x10000) & 0x3ff);
    }
    i += cp < 0 ? 1 : len;
  }
  let s = "";
  for (let k = 0; k < o; k += 8192) s += String.fromCharCode.apply(null, units.subarray(k, Math.min(o, k + 8192)));
  return s;
}

// A file's bytes as text, as prose.py's decode_file has it: UTF-16 after its byte order mark, if it has one, or from
// its first byte if it is markup that starts with "<?x" in UTF-16, as browsers detect it, or else UTF-8 as decodeText
// reads it, without NUL bytes unless it is markup, where a browser keeps them (ninth to eleventh reviews).
export function decodeFile(bytes, markup = false) {
  if (bytes.length >= 2 && ((bytes[0] === 0xff && bytes[1] === 0xfe) || (bytes[0] === 0xfe && bytes[1] === 0xff))) {
    return utf16Units(bytes.subarray(2), bytes[0] === 0xfe);
  }
  if (markup && UTF16_XML.some((sig) => startsWith(bytes, sig))) return utf16Units(bytes, bytes[0] === 0);
  return decodeText(markup || !bytes.includes(0) ? bytes : bytes.filter((b) => b !== 0));
}

// Whether a file starts as markup begins (MARKUP_START), after white space, as filetypes.py's starts_as_markup has
// it. Its first SNIFF bytes are read after a byte order mark of UTF-8 or UTF-16, and as UTF-16 if they start with
// "<?x" in UTF-16. Otherwise they are read one byte to a character, NUL bytes left out, as the plain reading leaves
// them out (eleventh and twelfth reviews).
export function startsAsMarkup(head) {
  let start;
  if (head.length >= 2 && ((head[0] === 0xff && head[1] === 0xfe) || (head[0] === 0xfe && head[1] === 0xff))) {
    start = utf16Units(head.subarray(2, 2 + SNIFF), head[0] === 0xfe);
  } else if (UTF16_XML.some((sig) => startsWith(head, sig))) {
    start = utf16Units(head.subarray(0, SNIFF), head[0] === 0);
  } else {
    const at = startsWith(head, [0xef, 0xbb, 0xbf]) ? 3 : 0;
    start = String.fromCharCode.apply(null, head.subarray(at, at + SNIFF).filter((b) => b !== 0));
  }
  let i = 0;
  while (i < start.length && SPACE.includes(start[i])) i++;
  return MARKUP_START.test(start.slice(i));
}

// Markup by its name, or by its start (startsAsMarkup) if its name is not that of plain text, so an XML file named,
// say, .conf loses its tags too (eleventh review). Markdown that starts with a tag is read as it is (seventh review).
// A Python package's metadata (isMetadata) is never markup, in its reading and in the test of its start (fifteenth
// review).
export function isMarkup(name, head = new Uint8Array(0)) {
  if (isMetadata(name)) return false;
  const e = ext(name);
  return MARKUP_EXTENSIONS.has(e) || (!TEXT_EXTENSIONS.has(e) && startsAsMarkup(head));
}

// The next place of a string at or after a position, each search remembered, as prose.py's _Ahead.
function aheadOf(text) {
  const last = new Map();
  return (pat, frm) => {
    const got = last.get(pat);
    if (got && got[0] <= frm && (got[1] < 0 || got[1] >= frm)) return got[1];
    const at = text.indexOf(pat, frm);
    last.set(pat, [frm, at]);
    return at;
  };
}

// From p, the first character of a tag's name: the place of the ">" that ends the tag, or -1, as prose.py's
// _tag_end.
function tagEnd(text, p, ahead) {
  const n = text.length;
  while (p < n && !NAME_END.includes(text[p])) p++;
  for (;;) {
    while (p < n && BETWEEN.includes(text[p])) p++;
    if (p >= n) return -1;
    if (text[p] === ">") return p;
    p++;
    while (p < n && !ATTR_END.includes(text[p])) p++;
    let e = p;
    while (e < n && WHITE.includes(text[e])) e++;
    if (e < n && text[e] === "=") {
      p = e + 1;
      while (p < n && WHITE.includes(text[p])) p++;
      if (p < n && (text[p] === '"' || text[p] === "'")) {
        const close = ahead(text[p], p + 1);
        if (close < 0) return -1;
        p = close + 1;
      } else {
        while (p < n && !VALUE_END.includes(text[p])) p++;
      }
    }
  }
}

function endTag(low, name, frm) {
  const pat = "</" + name;
  let at = low.indexOf(pat, frm);
  while (at >= 0 && (at + pat.length >= low.length || !NAME_END.includes(low[at + pat.length]))) {
    at = low.indexOf(pat, at + 1);
  }
  return at;
}

// Markup read left to right, much as the HTML tokenizer reads its data, as prose.py's strip_markup.
export function stripMarkup(text) {
  const codes = new Uint16Array(text.length);
  for (let i = 0; i < text.length; i++) {
    const c = text.charCodeAt(i);
    codes[i] = c >= 65 && c <= 90 ? c + 32 : c;
  }
  let low = "";
  for (let i = 0; i < codes.length; i += 8192) low += String.fromCharCode.apply(null, codes.subarray(i, i + 8192));
  const ahead = aheadOf(text);
  const n = text.length, out = [];
  let at = 0, i = 0;
  for (;;) {
    const j = text.indexOf("<", i);
    if (j < 0 || j + 1 >= n) break;
    const c = text[j + 1];
    let end, keepFrom = -1, keepTo = -1;
    if (text.startsWith("!--", j + 1)) {
      if (text.startsWith(">", j + 4)) end = j + 5;
      else if (text.startsWith("->", j + 4)) end = j + 6;
      else {
        const ends = [];
        for (const pat of ["-->", "--!>"]) {
          const x = ahead(pat, j + 4);
          if (x >= 0) ends.push(x + pat.length);
        }
        if (!ends.length) break;
        end = Math.min(...ends);
      }
    } else if (text.startsWith("![CDATA[", j + 1)) {
      end = j + 9;
    } else if (c === "!" || c === "?" || (c === "/" && j + 2 < n && text[j + 2] !== ">" && !isLetter(text[j + 2]))) {
      const x = ahead(">", j + 2);
      if (x < 0) break;
      end = x + 1;
    } else if (c === "/" && j + 2 < n && text[j + 2] === ">") {
      end = j + 3;
    } else if (isLetter(c) || c === "/") {
      const first = isLetter(c) ? j + 1 : j + 2;
      const x = tagEnd(text, first, ahead);
      if (x < 0) break;
      end = x + 1;
      if (isLetter(c)) {
        let stop = first;
        while (stop < n && !NAME_END.includes(text[stop])) stop++;
        const name = low.slice(first, stop);
        if (name === "plaintext") {
          out.push(text.slice(at, j));
          at = end;
          break;
        }
        if (DROPPED.has(name) || KEPT.has(name)) {
          const b = endTag(low, name, end);
          const y = b >= 0 ? tagEnd(text, b + 2, ahead) : -1;
          if (y < 0) break;
          if (KEPT.has(name)) { keepFrom = end; keepTo = b; }
          end = y + 1;
        }
      }
    } else {
      i = j + 1;
      continue;
    }
    out.push(text.slice(at, j));
    if (keepFrom >= 0) out.push(text.slice(keepFrom, keepTo));
    at = i = end;
  }
  out.push(text.slice(at));
  return out.join("");
}

function numeric(digits, base) {
  digits = digits.replace(/^0+/, "");
  if (digits.length > (base === 10 ? 7 : 6)) return "\ufffd";   // above 0x10FFFF
  const n = digits ? parseInt(digits, base) : 0;
  if (n === 0 || n > 0x10ffff || (n >= 0xd800 && n <= 0xdfff)) return "\ufffd";
  return String.fromCodePoint(WINDOWS_1252.get(n) ?? n);
}

// Character references decoded as HTML does in text, and as Python's html.unescape does.
export function decodeReferences(text) {
  if (!text.includes("&")) return text;
  const table = html5Table();
  return text.replace(REF, (whole, s) => {
    if (s[0] === "#") {
      if (s[1] === "x" || s[1] === "X") return numeric(s.slice(2).replace(/;$/, ""), 16);
      return numeric(s.slice(1).replace(/;$/, ""), 10);
    }
    let got = table.get(s);
    if (got !== undefined) return got;
    const cps = Array.from(s);   // the longest name it starts with, counted in code points as Python does
    for (let x = cps.length - 1; x > 1; x--) {
      got = table.get(cps.slice(0, x).join(""));
      if (got !== undefined) return got + cps.slice(x).join("");
    }
    return whole;
  });
}

// A file's text: its bytes decoded (decodeFile) and, if it is markup by its name or its start (isMarkup), without its
// markup and with its character references decoded. A Python package's metadata (isMetadata) is not markup and
// keeps what follows its first empty line, its description from metadata version 2.1, as prose.py's read has it
// (fourteenth review).
export function readText(bytes, name) {
  if (isMetadata(name)) {
    const text = decodeFile(bytes);
    const found = /\n\r?\n/.exec(text);
    return found ? text.slice(found.index + found[0].length) : "";
  }
  if (isMarkup(name, bytes.subarray(0, SNIFF + 3))) return decodeReferences(stripMarkup(decodeFile(bytes, true)));
  return decodeFile(bytes);
}

// Control characters, default-ignorable code points and noncharacters removed: between a letter and its marks they
// would keep them from composing (seventh and eighth reviews).
export function dropIgnored(text) {
  return text.replace(IGNORED, "");
}

// A character whose NFKD form begins with a combining mark (general category M) counts as a mark, and a run of
// more than MARK_RUN of them keeps its first MARK_RUN, much as in Unicode's stream-safe text format (UAX #15). So
// NFKC never sees a long run of marks: on one it can take time that grows with the square of its length. That
// covers characters NFKC turns into marks, such as U+FF9E. Marks are never kept in the stream. A loop, since a
// regular expression over a long run can exhaust the stack.
const IS_MARK = /^\p{M}/u;
let MARKS_BMP = null;
const MARKS_ASTRAL = new Map();
function isMark(cp) {
  if (cp < 0x300) return false;
  if (cp < 0x10000) {
    if (!MARKS_BMP) {
      MARKS_BMP = new Uint8Array(0x10000);
      for (let c = 0x300; c < 0x10000; c++) {
        if ((c < 0xd800 || c > 0xdfff) && IS_MARK.test(String.fromCharCode(c).normalize("NFKD"))) MARKS_BMP[c] = 1;
      }
    }
    return MARKS_BMP[cp] === 1;
  }
  let got = MARKS_ASTRAL.get(cp);
  if (got === undefined) {
    got = IS_MARK.test(String.fromCodePoint(cp).normalize("NFKD"));
    if (MARKS_ASTRAL.size < 4096) MARKS_ASTRAL.set(cp, got);
  }
  return got;
}

export function capMarks(text) {
  const parts = [];
  let run = 0, keepFrom = 0, dropping = false;
  for (let i = 0; i < text.length;) {
    const c = text.charCodeAt(i);
    let cp = c, size = 1;
    if (c >= 0xd800 && c <= 0xdbff && i + 1 < text.length) {
      const d = text.charCodeAt(i + 1);
      if (d >= 0xdc00 && d <= 0xdfff) { cp = ((c - 0xd800) << 10) + (d - 0xdc00) + 0x10000; size = 2; }
    }
    if (isMark(cp)) {
      run++;
      if (run === MARK_RUN + 1) { parts.push(text.slice(keepFrom, i)); dropping = true; }
    } else {
      if (dropping) { keepFrom = i; dropping = false; }
      run = 0;
    }
    i += size;
  }
  if (!parts.length) return text;
  if (!dropping) parts.push(text.slice(keepFrom));
  return parts.join("");
}

export function normalizeProse(text) {
  return capMarks(dropIgnored(text)).normalize("NFKC").toLowerCase().replaceAll("\u03c2", "\u03c3").replace(FILLERS, "")
    .replace(NOT_KEPT, "");
}

// After NFKC every step works on one character at a time, so the text is taken in pieces, never splitting a
// surrogate pair, and no more of it than fills the stream.
export function proseStream(bytes, name) {
  const text = capMarks(dropIgnored(readText(bytes, name))).normalize("NFKC");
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

// Bytes of numbers, hexadecimal data and hashes: a k-gram made only of these gives no feature (eleventh review).
const HEXISH = new Uint8Array(256);
for (const c of "0123456789abcdefx") HEXISH[c.charCodeAt(0)] = 1;

export async function proseHashes(bytes, name, { k = PROSE_K, w = PROSE_W } = {}) {
  const stream = proseStream(bytes, name);
  const picked = selectStarts(rolling(stream, await buzTable(), k), w);
  const starts = [];   // a k-gram equal to the one picked just before it is not hashed again
  for (let t = 0; t < picked.length; t++) {
    let same = t > 0;
    for (let j = 0; same && j < k; j++) same = stream[picked[t] + j] === stream[picked[t - 1] + j];
    if (same) continue;
    let hexish = true;
    for (let j = 0; hexish && j < k; j++) hexish = HEXISH[stream[picked[t] + j]] === 1;
    if (!hexish) starts.push(picked[t]);
  }
  const prefix = enc.encode(PROSE_DOMAIN + "\x00");
  const buf = new Uint8Array(prefix.length + k);
  buf.set(prefix, 0);
  const out = new Set();
  for (const s of starts) {
    buf.set(stream.subarray(s, s + k), prefix.length);
    out.add(sha256Prefix8(buf));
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
  if (bytes.length <= PROSE_MAX_BYTES && readsAsText(kind, bytes.subarray(0, 65536), name)) {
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
