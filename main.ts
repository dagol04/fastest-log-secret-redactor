// Fastest Log Secret Redactor: mask API keys, emails and card numbers,
// in that exact order, leaving every other byte untouched.
//
// The input is read as latin1 so each byte is one char: the patterns only
// name ASCII characters, so multi-byte UTF-8 sequences pass through
// unchanged and the output is byte-for-byte the input with matches
// replaced (CRLF, missing final newline and spacing all preserved),
// with no UTF-8 decode/encode round trip.
//
// Keys and emails are scanned by hand, anchored on a rare trigger
// ("k_" for keys, "@" for emails) via indexOf, which hops over the bulk
// of the log in native code. The brief's email regex is the expensive
// pass (it backtracks at nearly every word); the anchored scan is
// linear. Each scanner reproduces the leftmost, greedy, non-overlapping
// match semantics of its regex, and each pass runs on the text the
// previous pass produced, exactly as specified:
//   1. /(sk|pk|mfk)_[A-Za-z0-9_-]{12,}/g                 -> [KEY]
//   2. /[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}/g -> [EMAIL]
//   3. /\b(?:\d{4}[- ]?){3}\d{4}\b/g                     -> [CARD]
// Cards keep the native regex, unrolled with explicit digits, which
// measured faster than both the grouped form and a hand scanner.
import { readFileSync, writeFileSync, readdirSync } from 'node:fs';

// Character-class flags for every latin1 byte:
//   1 = key character    [A-Za-z0-9_-]
//   2 = email local part [A-Za-z0-9._%+-]
//   4 = email domain     [A-Za-z0-9.-]
//   8 = letter           [A-Za-z]
const FLAGS = new Uint8Array(256);
for (let c = 48; c <= 57; c++) FLAGS[c] = 1 | 2 | 4; // 0-9
for (let c = 65; c <= 90; c++) FLAGS[c] = 1 | 2 | 4 | 8; // A-Z
for (let c = 97; c <= 122; c++) FLAGS[c] = 1 | 2 | 4 | 8; // a-z
FLAGS[95] = 1 | 2; // _
FLAGS[45] = 1 | 2 | 4; // -
FLAGS[46] = 2 | 4; // .
FLAGS[37] = 2; // %
FLAGS[43] = 2; // +

// Pass 1: API keys. Every key contains "k_" (sk_, pk_, mfk_), so hop
// from one "k_" to the next and check what precedes it. A match may
// start inside a word (disk_usage_bytes_total -> di[KEY]).
function redactKeys(s) {
  let parts = null;
  let copied = 0; // s[0..copied) already emitted into parts
  let floor = 0; // end of last match; a new match may not start before it
  let search = 0; // where the next "k_" search begins
  const n = s.length;
  for (;;) {
    const k = s.indexOf('k_', search);
    if (k < 0) break;
    let start = -1;
    if (k >= 1) {
      const before = s.charCodeAt(k - 1);
      if (before === 115 || before === 112) {
        start = k - 1; // sk_ or pk_
      } else if (before === 102 && k >= 2 && s.charCodeAt(k - 2) === 109) {
        start = k - 2; // mfk_
      }
    }
    if (start < floor) {
      search = k + 1;
      continue;
    }
    // Greedy run of key characters after the underscore; a key needs
    // at least 12 of them (end - k >= 2 + 12).
    let end = k + 2;
    while (end < n && (FLAGS[s.charCodeAt(end)] & 1)) end++;
    if (end - k >= 14) {
      if (parts === null) parts = [];
      parts.push(s.slice(copied, start), '[KEY]');
      copied = end;
      floor = end;
      search = end;
    } else {
      // Too short. Any "k_" inside this short run has even fewer
      // characters after it, but keep scanning simply and safely.
      search = k + 1;
    }
  }
  if (parts === null) return s;
  parts.push(s.slice(copied));
  return parts.join('');
}

// Pass 2: emails, anchored on "@". For each "@", the local part is the
// maximal run of local characters ending just before it (clamped to the
// end of the previous match, where the regex search resumes), and the
// domain part is resolved the way the greedy regex backtracks: the
// rightmost dot in the maximal domain run that is followed by at least
// two letters, taking all consecutive letters after that dot (so
// a@b.co1 -> [EMAIL]1 and a@b.com.x@y.org -> [EMAIL][EMAIL]). If an "@"
// yields no email, the search moves to the next "@" but the floor (the
// previous match's end) stays: a later email's local part may reach
// back into this "@"'s domain run (in a@b@c.com the match is b@c.com,
// giving "a@" + "[EMAIL]").
function redactEmails(s) {
  let parts = null;
  let copied = 0;
  let floor = 0; // end of last match; a new match may not start before it
  let search = 0; // where the next "@" search begins
  const n = s.length;
  for (;;) {
    const at = s.indexOf('@', search);
    if (at < 0) break;
    // Local part: walk back over local characters, not past the floor.
    let start = at;
    while (start > floor && (FLAGS[s.charCodeAt(start - 1)] & 2)) start--;
    if (start === at) {
      search = at + 1;
      continue;
    }
    // Maximal domain run after "@".
    let runEnd = at + 1;
    while (runEnd < n && (FLAGS[s.charCodeAt(runEnd)] & 4)) runEnd++;
    // Rightmost usable dot: at least one domain char before it, and at
    // least two letters after it.
    let end = -1;
    for (let d = runEnd - 1; d >= at + 2; d--) {
      if (
        s.charCodeAt(d) === 46 &&
        d + 2 < runEnd &&
        (FLAGS[s.charCodeAt(d + 1)] & 8) &&
        (FLAGS[s.charCodeAt(d + 2)] & 8)
      ) {
        end = d + 1;
        while (end < n && (FLAGS[s.charCodeAt(end)] & 8)) end++;
        break;
      }
    }
    if (end < 0) {
      search = at + 1;
      continue;
    }
    if (parts === null) parts = [];
    parts.push(s.slice(copied, start), '[EMAIL]');
    copied = end;
    floor = end;
    search = end;
  }
  if (parts === null) return s;
  parts.push(s.slice(copied));
  return parts.join('');
}

const inputDir = process.env.MAKEFUN_INPUT_DIR || '/input';
const outputDir = process.env.MAKEFUN_OUTPUT_DIR || '/output';
const name = readdirSync(inputDir).find((f) => f.endsWith('.in'));
const raw = readFileSync(inputDir + '/' + name);
let text = raw.toString('latin1');
text = redactKeys(text);
text = redactEmails(text);
// Pass 3: cards. Unrolled form of /\b(?:\d{4}[- ]?){3}\d{4}\b/g: the
// same matches (each gap is empty or one "-" or space), faster in V8.
text = text.replace(/\b\d\d\d\d[- ]?\d\d\d\d[- ]?\d\d\d\d[- ]?\d\d\d\d\b/g, '[CARD]');
writeFileSync(outputDir + '/' + name.slice(0, -3) + '.out', text, 'latin1');
