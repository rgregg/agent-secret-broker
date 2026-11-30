"""The one masker for credential values in anything an upstream sends back.

An upstream can echo a filled header in a different spelling: JSON-escaped (a slash as backslash-slash,
\\uXXXX escapes in either case), URL-encoded (once or twice), HTML entities, base64 (at any of the three byte
alignments an embedded occurrence can have), base32, hex, another case, or one line of a multi-line value
(a PEM key). For each secret value this module masks its raw form and those transformed forms.

* A value is masked only from MIN_LEN (8) bytes, in every form, so a short word such as `true` or `name` never
  corrupts ordinary text. Derived forms are likewise kept from MIN_DERIVED (8) characters.
* Text is matched case-insensitively (lowercased text against lowercased forms, spans mapped back only when
  lowercasing keeps the length), and a text with `%` escapes is also checked percent-decoded.
* Every form is used, found with plain `str.find`; overlapping and adjacent spans are merged and replaced in one
  pass. Beyond MAX_VALUES / MAX_FORMS / MAX_TOTAL_CHARS / MAX_SPANS the response is withheld whole (WITHHELD),
  never masked partly.
* Base64: the value, and `Bearer `/`Token `/`Basic ` + value, are encoded with 0, 1 and 2 unknown bytes before
  them; the leading characters that depend on those bytes and the trailing character of a partial group are
  dropped, in standard and URL-safe alphabets, so the remainder appears wherever the secret does. (Base32 is
  masked at alignment zero only.)
* A body (`Masker.body`) is masked over the whole read (the caller reads `margin` extra bytes past the cut) and
  cut at the same byte the agent's limit falls on; every rule is decided on the text as received. A trailing
  proper PREFIX (4+ characters) of any form at the end of a cut body is masked, and so is a leading proper
  SUFFIX (4+) of any form at the very start of a body (an upstream that honours a Range request can begin
  mid-secret); a partial of MIN_LEN+ bytes in any percent-encoding (the binary path's rule) masks the whole
  window at that end.
"""
import base64
import bisect
import codecs
import html
import io
import json
import re
import struct
import sys
import threading
from array import array
from collections import OrderedDict
import urllib.parse

MIN_LEN = 8                 # a secret value (or one line of it) shorter than this many bytes is never masked
TAIL_MIN = 4                # shortest partial form masked at a cut/start (and the width of the prefix/suffix index)
MIN_DERIVED = 8
MIN_DERIVED_SOURCE = 6      # (and the value itself must have at least this many characters)
MAX_VALUES = 200          # secret values in one response's masker
MAX_FORMS = 2000          # forms in one response ...
MAX_TOTAL_CHARS = 400_000     # ... and their summed length; beyond either the response is withheld, never partly masked
MAX_SPANS = 200_000       # occurrences in one text
MARK = "***"
WITHHELD = "*** (response withheld: too many credential values to mask it safely)"


def _b64_variants(raw):
    out = set()
    for pad in (0, 1, 2):
        data = b"\x00" * pad + raw
        for enc in (base64.b64encode(data).decode(), base64.urlsafe_b64encode(data).decode()):
            full = enc.rstrip("=")
            if pad == 0:
                out |= {enc, full}                  # the value encoded on its own, padded or not
            part = full[(0, 2, 3)[pad]:]            # drop what depends on the unknown bytes before
            if len(data) % 3:
                part = part[:-1]                    # the last, partial group depends on the bytes that follow
            out.add(part)
    return out


def _uesc(v, upper):
    s = "".join("\\u%04X" % ord(c) if upper else "\\u%04x" % ord(c) for c in v if ord(c) < 0x10000)
    return s


def _blen(v):
    return len(v.encode("utf-8", "replace"))


def split_forms(value):
    """(raw_forms, derived_forms) of one secret value of MIN_LEN+ bytes (and of each MIN_LEN+ line of it);
    nothing shorter is masked in any spelling."""
    if not isinstance(value, str) or _blen(value) < MIN_LEN:
        return set(), set()
    parts = {value, value.rstrip("\r\n")}
    for line in value.splitlines():
        line = line.strip()
        if _blen(line) >= MIN_LEN:
            parts.add(line)
    raw, der = set(), set()
    for v in parts:
        if _blen(v) < MIN_LEN:
            continue
        raw.add(v)
        q = urllib.parse.quote(v, safe="")
        der |= {urllib.parse.quote(q, safe=""), v.encode("utf-8", "replace").hex(),
                v.encode("utf-8", "replace").hex().upper()}
        b32 = base64.b32encode(v.encode("utf-8", "replace")).decode()
        der |= {b32, b32.rstrip("="), b32.lower(), b32.rstrip("=").lower()}
        for prefix in ("", "Bearer ", "Token ", "Basic "):
            der |= _b64_variants((prefix + v).encode("utf-8", "replace"))
        if len(v) >= MIN_DERIVED_SOURCE:
            j = json.dumps(v)[1:-1]
            jl = json.dumps(v, ensure_ascii=False)[1:-1]
            der |= {j, jl, j.replace("/", "\\/"), jl.replace("/", "\\/"), v.lower(), v.upper(),
                    urllib.parse.quote(v), q, urllib.parse.quote_plus(v), q.lower(),
                    _uesc(v, True), _uesc(v, False), html.escape(v), html.escape(v, quote=False),
                    "".join("&#%d;" % ord(c) for c in v), "".join("&#x%x;" % ord(c) for c in v),
                    "".join("&#x%X;" % ord(c) for c in v)}
    return raw, {f for f in der if len(f) >= MIN_DERIVED} - raw


def forms_of(value):
    raw, der = split_forms(value)
    return raw | der


INDEX_MAX_GRAMS = 100_000    # byte-group index entries per masker; past this, byte search falls back to one find per form


class _GramLevel:
    """Every k-byte group of these forms, at every offset, keyed by its native integer value. A match of a form
    `L >= 2k - 1` bytes long contains a whole k-byte group that starts at a multiple of k in the searched buffer,
    so a buffer none of whose aligned k-byte groups is a key cannot contain any of these forms."""

    def __init__(self, forms, k, code):
        self.k, self.code = k, code
        at = self.at = {}
        order = sys.byteorder
        for f in forms:
            for o in range(len(f) - k + 1):
                g = int.from_bytes(f[o:o + k], order)
                have = at.get(g)
                if have is None:
                    at[g] = (f,)
                elif f not in have:
                    at[g] = have + (f,)
        self.keys = frozenset(at)

    def candidates(self, low):
        """The forms that may occur in `low`: those holding one of its aligned k-byte groups."""
        if not self.keys:
            return ()
        pad = -len(low) % self.k                # padding can add a group but never hide one inside a match
        groups = memoryview(low + b"\0" * pad if pad else low).cast(self.code)
        if self.keys.isdisjoint(groups):
            return ()
        return {f for g in self.keys.intersection(groups) for f in self.at[g]}


class _ByteIndex:
    """Finds whether any of `forms` (lowercase bytes) occurs in a lowercased buffer: one `find` per form, until
    this masker has searched BUILD_AFTER bytes with more than DIRECT_MAX forms; from then on aligned byte groups
    rule out almost every buffer in one pass whatever the number of forms (8-byte groups for forms of 15+ bytes,
    4-byte ones for 7 to 14), and only the forms a buffer shares a group with are searched for. Small responses
    and frames never pay for building the groups; a long download pays once."""

    DIRECT_MAX = 30             # up to this many forms, the plain finds are as fast
    BUILD_AFTER = 256 * 1024    # bytes searched before the groups are built

    def __init__(self, forms):
        self.forms = forms
        self.max_len = max((len(f) for f in forms), default=0)
        self.searched = 0
        self.short = None       # set once the groups are built
        grams = sum(max(len(f) - 3, 0) for f in forms)
        self.can_build = len(forms) > self.DIRECT_MAX and grams <= INDEX_MAX_GRAMS and _GRAM_CODES is not None

    def _build(self):
        mid = _GramLevel([f for f in self.forms if 7 <= len(f) < 15], 4, _GRAM_CODES[0])
        long = _GramLevel([f for f in self.forms if len(f) >= 15], 8, _GRAM_CODES[1])
        self.mid, self.long = mid, long
        self.short = [f for f in self.forms if len(f) < 7]      # last: other threads read the levels after this

    def any_in(self, low):
        if self.short is None:
            if self.can_build:
                self.searched += len(low)
                if self.searched > self.BUILD_AFTER:
                    self._build()
            if self.short is None:
                return any(low.find(f) >= 0 for f in self.forms)
        if any(low.find(f) >= 0 for f in self.short):
            return True
        return any(low.find(f) >= 0 for lv in (self.mid, self.long) for f in lv.candidates(low))


def _gram_codes():
    """The memoryview formats that read native 4- and 8-byte unsigned integers, or None (then no index)."""
    try:
        if struct.calcsize("I") == 4 and struct.calcsize("Q") == 8:
            return ("I", "Q")
    except struct.error:
        pass
    return None


_GRAM_CODES = _gram_codes()


def _forms_in(index, buf):
    """True when any (lowercase) form of `index` occurs in `buf`, ASCII case-insensitively, as is or, when `buf`
    holds a percent sign, percent-decoded (the text masker's second pass)."""
    if index.any_in(buf.lower()):
        return True
    if b"%" not in buf:
        return False
    return any(index.any_in(urllib.parse.unquote_to_bytes(buf[st:en]).lower())
               for st, en in _escape_windows(buf, 3 * index.max_len))


_ESCAPE = re.compile(rb"%[0-9A-Fa-f]{2}")


def _escape_windows(buf, reach):
    """The merged stretches of `buf` within `reach` bytes of a `%XX` escape. A form that appears only once `buf` is
    percent-decoded holds at least one escape and spans at most `reach` (3 x its length) raw bytes, so it lies
    in one stretch; whether a `%` starts an escape depends only on the two bytes after it, so decoding a stretch
    gives exactly the bytes the whole buffer decodes to there, once no edge falls inside an escape (escapes never
    overlap: a hex digit is not `%`). Without an escape decoding changes nothing: no stretch."""
    out = []
    for m in _ESCAPE.finditer(buf):
        st, en = max(m.start() - reach, 0), min(m.end() + reach, len(buf))
        for back in (1, 2):                                     # an edge inside an escape moves to its start
            if st >= back and _ESCAPE.match(buf, st - back):
                st -= back
                break
        for back in (1, 2):                                     # ... or to its end
            if en >= back and _ESCAPE.match(buf, en - back):
                en += 3 - back
                break
        if out and st <= out[-1][1]:
            out[-1] = (out[-1][0], en)
        else:
            out.append((st, en))
    return out


def starts_in_form(forms, head):
    """True when `head` (lowercase) begins with the last MIN_LEN or more bytes of some form."""
    for f in forms:
        for k in range(MIN_LEN, min(len(f) - 1, len(head)) + 1):
            if head.startswith(f[-k:]):
                return True
    return False


def ends_in_form(forms, tail):
    """True when `tail` (lowercase) ends with the first MIN_LEN or more bytes of some form."""
    for f in forms:
        for k in range(MIN_LEN, min(len(f) - 1, len(tail)) + 1):
            if tail.endswith(f[:k]):
                return True
    return False


_ASCII_LOWER = str.maketrans("ABCDEFGHIJKLMNOPQRSTUVWXYZ", "abcdefghijklmnopqrstuvwxyz")
_HEX = b"0123456789abcdefABCDEF"


def starts_in_form_dec(forms, head):
    """`starts_in_form`, also on the percent-decoded head, and on the head with one or two leading hex digits
    removed (a body that starts inside an escape: `3uper...` or `53uper...` after a cut `%`/`%5`)."""
    cands = [head]
    if head[:1] and head[0] in _HEX:
        cands.append(head[1:])
        if head[1:2] and head[1] in _HEX:
            cands.append(head[2:])
    for c in cands:
        if starts_in_form(forms, c) or (b"%" in c and starts_in_form(forms, urllib.parse.unquote_to_bytes(c).lower())):
            return True
    return False


_OPEN_ESCAPE = re.compile(rb"%[0-9A-Fa-f]?$")


def ends_in_form_dec(forms, tail):
    """`ends_in_form`, also on the percent-decoded tail, and on the tail without a trailing `%` or `%X` (a cut
    that landed inside an escape)."""
    cands = [tail]
    m = _OPEN_ESCAPE.search(tail)
    if m:
        cands.append(tail[:m.start()])
    for c in cands:
        if ends_in_form(forms, c) or (b"%" in c and ends_in_form(forms, urllib.parse.unquote_to_bytes(c).lower())):
            return True
    return False


class Masker:
    """Plain, auditable matching: for each form, find ALL its occurrences in the ORIGINAL text with
    `str.find`, merge the overlapping and adjacent spans, replace the merged spans with the mark in one pass.
    Nothing is leftmost-first, so overlapping or nested forms can never leave a fragment behind.

    Bounded work: at most MAX_VALUES values, MAX_FORMS forms and MAX_TOTAL_CHARS summed form length per
    response, and at most MAX_SPANS spans per pass over a text. The limits apply per pass, not per response: a
    text is swept as received and, when it holds `%` escapes, again percent-decoded, and a WebSocket text frame is
    swept once to decide what to hold back and once more to mask it, so one text can take up to four sweeps, each
    within these limits. Beyond any of them the response is WITHHELD whole (`over_budget`); forms are never
    dropped. Construction never raises: an empty list is a masker that
    matches nothing, and a failure while building the forms is an over-budget masker."""

    _is_lc = False

    def __init__(self, values):
        self.forms, self.over_budget, self.max_len = [], False, 0
        self._first, self._last = {}, {}
        try:
            vals = [v for v in values if isinstance(v, str) and _blen(v) >= MIN_LEN]
            vals = list(dict.fromkeys(vals))
            if len(vals) > MAX_VALUES:
                self.over_budget = True
                return
            seen, total = set(), 0
            for v in vals:
                r, d = split_forms(v)
                for f in sorted(r) + sorted(d):
                    if f not in seen:
                        seen.add(f)
                        total += len(f)
                if len(seen) > MAX_FORMS or total > MAX_TOTAL_CHARS:
                    self.over_budget = True
                    return
            self.forms = sorted(seen, key=len, reverse=True)
        except Exception:       # noqa: BLE001 -- fail closed, never raise from construction
            self.forms, self.over_budget = [], True
        finally:
            self._index()       # every return above (over budget included) still leaves a fully indexed masker

    def _index(self):
        self.max_len = max((len(f) for f in self.forms), default=0)
        self._first, self._last = {}, {}
        self._short = {f[:k] for f in self.forms for k in (1, 2, 3)}     # every 1 to 3 character start of a form
        for f in self.forms:
            self._first.setdefault(f[:TAIL_MIN], []).append(f)
            self._last.setdefault(f[-TAIL_MIN:], []).append(f)
        lows = {f.lower() for f in self.forms}
        self._lower = sorted(lows, key=len, reverse=True)                # forms matched against lowercased text
        self.forms_lower = [f.encode("utf-8", "replace") for f in self._lower]
        # What byte scanning compares against `bytes.lower()` (ASCII-only): the case-folded forms, plus each form
        # as written with only its ASCII letters lowered, so non-ASCII letters match in the case they were stored.
        self._bforms = sorted(set(self.forms_lower) | {f.encode("utf-8", "replace").lower() for f in self.forms},
                              key=len, reverse=True)
        # What the ASCII-lowered text is compared against: the same set as `_bforms`, as text (ASCII lowering never
        # changes the length, so these spans always map back, whatever else the text holds)
        self._alower = sorted({f.translate(_ASCII_LOWER) for f in self.forms} | lows, key=len, reverse=True)
        self._ascii_text_forms = [f for f in self._alower if f.isascii()]   # all ASCII text can contain
        self._lc = None
        if not self._is_lc:
            self._lc = Masker.__new__(Masker)
            self._lc.__dict__.update(forms=self._lower, over_budget=self.over_budget, _is_lc=True)
            self._lc._index()

    @classmethod
    def from_forms(cls, forms):
        """A masker over exactly these forms (TAIL_MIN+ characters each); the seam the property tests use."""
        m = cls([])
        m.forms = sorted({f for f in forms if isinstance(f, str) and len(f) >= TAIL_MIN}, key=len, reverse=True)
        m._index()
        return m

    @property
    def margin(self):
        """Extra bytes to read past a cut so a secret straddling it is seen whole."""
        return 4 * self.max_len + 16

    def _spans(self, text, ci=False):
        """Merged (start, end) spans of every occurrence of every form in `text`; None when over the span budget.
        With `ci`, also the occurrences of the lowercased forms in the lowercased text (when lowercasing keeps
        the length, so spans map back), and always those in the ASCII-lowered text (what the binary path compares:
        a character such as U+0130 that changes length under `lower()` cannot switch that pass off)."""
        spans = set()       # a set: the same occurrence found by several passes counts once
        passes = [(text, self.forms)]
        if ci and not self._is_lc and text.isascii():
            # ASCII text: lower() and the ASCII lowering give the same string, and any form found in the text
            # is found lowercased in it at the same place, so one pass over the lowered text finds every span
            # the three passes below would (the common case, at a third of the cost).
            passes = [(text.lower(), self._ascii_text_forms)]
        elif ci and not self._is_lc:
            low = text.lower()
            if len(low) == len(text):
                passes.append((low, self._lower))
            passes.append((text.translate(_ASCII_LOWER), self._alower))
        for t, forms in passes:
            for f in forms:
                i = t.find(f)
                while i >= 0:
                    spans.add((i, i + len(f)))
                    if len(spans) > MAX_SPANS:
                        return None
                    i = t.find(f, i + 1)
        spans = sorted(spans)
        merged = []
        for st, en in spans:
            if merged and st <= merged[-1][1]:          # overlapping or adjacent
                if en > merged[-1][1]:
                    merged[-1] = (merged[-1][0], en)
            else:
                merged.append((st, en))
        return merged

    def mask(self, text):
        """Mask every form, in any case, then (when the text has `%` escapes) once more percent-decoded."""
        t = self._mask_plain(text)
        if t and t != MARK and "%" in t:                      # a partly percent-encoded spelling
            d = unquote(t)
            if d != t:
                d2 = self._mask_plain(d)
                if d2 != d:
                    return d2
        return t

    def _mask_plain(self, text):
        if not text:
            return text
        if self.over_budget:
            return MARK
        if not self.forms:
            return text
        spans = self._spans(text, ci=True)
        if spans is None:
            return MARK
        if not spans:
            return text
        out, pos = [], 0
        for st, en in spans:
            out.append(text[pos:st])
            out.append(MARK)
            pos = en
        out.append(text[pos:])
        return "".join(out)

    @property
    def byte_index(self):
        """The byte search over `_bforms`, built on first use (a race only builds it twice)."""
        idx = self.__dict__.get("_byte_index")
        if idx is None or idx.forms is not self._bforms:
            idx = self.__dict__["_byte_index"] = _ByteIndex(self._bforms)
        return idx

    def hit_in_bytes(self, buf):
        """True when any form occurs in `buf` (ASCII case-insensitive). An over-budget masker is always a hit."""
        if self.over_budget:
            return True
        return _forms_in(self.byte_index, buf)

    def tail_prefix_len_ci(self, text, min_len=TAIL_MIN):
        """`tail_prefix_len`, also counting a differently-cased spelling (the longer of the two)."""
        k = self.tail_prefix_len(text, min_len)
        low = text.lower()
        if self._lc is not None and len(low) == len(text):
            k = max(k, self._lc.tail_prefix_len(low, min_len))
        return k

    def tail_prefix_len(self, text, min_len=TAIL_MIN):
        """Length of the longest suffix (`min_len` or more chars, at most 3 below TAIL_MIN) of `text` that is a proper
        prefix of some form: the part of a stream that could still turn into a secret when more text arrives (0 when
        there is none)."""
        for k in range(min(len(text), self.max_len - 1), max(1, min_len) - 1, -1):
            tail = text[-k:]
            if k < TAIL_MIN:
                if tail in self._short:
                    return k
                continue
            for f in self._first.get(tail[:TAIL_MIN], ()):
                if len(f) > k and f.startswith(tail):
                    return k
        return 0

    def _tail_len(self, text):
        """Length of the longest trailing proper prefix (4+ chars) of any form at the end of `text` (0 if none)."""
        for k in range(min(len(text), self.max_len - 1), TAIL_MIN - 1, -1):
            tail = text[-k:]
            for f in self._first.get(tail[:TAIL_MIN], ()):
                if len(f) > k and f.startswith(tail):
                    return k
        return 0

    def _head_len(self, text):
        """Length of the longest leading proper suffix (4+ chars) of any form at the start of `text` (0 if none)."""
        for k in range(min(len(text), self.max_len - 1), TAIL_MIN - 1, -1):
            head = text[:k]
            for f in self._last.get(head[-TAIL_MIN:], ()):
                if len(f) > k and f.endswith(head):
                    return k
        return 0

    def mask_tail(self, text):
        """Mask a trailing proper prefix (4+ chars) of any form at the end of `text` (the longest one)."""
        k = self._tail_len(text)
        return text[:-k] + MARK if k else text

    def mask_head(self, text):
        """Mask a leading proper suffix (4+ chars) of any form at the very start of `text` (the longest one)."""
        k = self._head_len(text)
        return MARK + text[k:] if k else text

    def body(self, raw, cut):
        """The agent-facing text of `raw` bytes (read up to cut + margin), cut at `cut` bytes. Returns WITHHELD
        when over budget.

        Every decision is made on the text as received, before anything is rewritten, and recorded as a range of
        its characters; the ranges are merged and each becomes one MARK, so no rule can hide evidence from
        another:
        * every form, in any case, as is and percent-decoded (decoded spans mapped back to the escapes they came
          from), over the whole read, margin included, so a secret straddling the cut is masked whole;
        * at the start, the longest raw leading suffix (TAIL_MIN+) of a form, and, when the binary rule
          (`starts_in_form_dec` on the raw bytes) is a hit, the whole partial window at the start;
        * when bytes were read past `cut`, the same at the end of the text cut at `cut` bytes (`_tail_len`, and
          `ends_in_form_dec` on the raw bytes cut at `cut`), the window ending at the cut."""
        if self.over_budget:
            return WITHHELD
        text = raw.decode("utf-8", "replace")
        more = len(raw) > cut
        # characters wholly inside raw[:cut] (an incomplete trailing sequence is held back, not replaced)
        c = len(codecs.getincrementaldecoder("utf-8")("replace").decode(raw[:cut])) if more else len(text)
        marks = self._text_marks(text)
        if marks is None:
            return WITHHELD
        w = self._partial_window()                  # bytes; as characters it covers at least that many bytes
        k = self._head_len(text)
        if k:
            marks.append((0, k))
        if starts_in_form_dec(self._bforms, raw[:w].lower()):
            marks.append((0, min(len(text), w)))
        if more:
            k = self._tail_len(text[:c])
            if k:
                marks.append((c - k, c))
            if ends_in_form_dec(self._bforms, raw[:cut][-w:].lower()):
                marks.append((max(0, c - w), c))
        return _render(text, c, marks)

    def _text_marks(self, text):
        """(start, end) character ranges of every form in `text`, in any case, as is and percent-decoded (decoded
        spans mapped back to the escapes they came from); None when over the span budget or when the decoded text
        cannot be mapped back (the caller fails closed)."""
        marks = self._spans(text, ci=True)
        if marks is None:
            return None
        if "%" in text:
            mapped = _unquote_map(text)
            if mapped is None:
                return None
            dec, origin = mapped
            if dec != text:
                ds = self._spans(dec, ci=True)
                if ds is None:
                    return None
                marks = marks + [(origin(st)[0], origin(en - 1)[1]) for st, en in ds]
        return marks

    def mask_head_window(self, text, w):
        """`text` with its first `w` characters masked, decided as `body` decides: the forms are found on the text
        as received and merged with the window, so a form that overlaps the window is masked whole (never cut so
        that only its end is left), and a form that starts inside the window and is unfinished at the end of the
        text (a literal or percent-decoded trailing prefix) is masked to the end. MARK when over budget or the
        text cannot be mapped."""
        if self.over_budget:
            return MARK
        marks = self._text_marks(text)
        if marks is None:
            return MARK
        n = len(text)
        # A secret that starts inside the window and is still unfinished at the end of the text: the MARK would
        # hide its start from the hold logic, so mask it through to the end (the guard masks its continuation).
        st = n - self.tail_prefix_len_ci(text, 1)
        # A trailing MIN_LEN+ prefix, however percent-encoded and cut inside an escape, lies within the last
        # `_partial_window()` bytes, so only that many characters (at least as many bytes) are walked.
        seg = text[-self._partial_window():]
        if "%" in seg:
            sb = seg.encode("utf-8", "surrogatepass")
            b = tail_prefix_start(self._bforms, sb)
            if b is not None:
                before = text[:n - len(seg)]      # counted as the whole-text walk counts it (lone surrogates dropped)
                if not before.isascii():
                    before = before.encode("utf-8", "surrogatepass").decode("utf-8", "ignore")
                st = min(st, len(before) + len(sb[:b].decode("utf-8", "ignore")))
        if st < min(n, w):
            marks = marks + [(st, n)]
        return _render(text, n, marks + [(0, min(n, w))])

    def _partial_window(self):
        """Bytes that can hold a form's partial, however it is percent-encoded (3 bytes per byte, plus an escape
        cut in two)."""
        return 3 * max((len(f) for f in self._bforms), default=1) + 2


def _render(text, c, marks):
    """`text[:c]` with each merged (overlapping or adjacent) range of `marks` replaced by one MARK. A range clipped
    at `c` to fewer bytes than MARK is widened to the left, so the result never exceeds the bytes of `text[:c]`
    unless `text[:c]` itself is shorter than MARK (a cut under 3 bytes that ends in a masked range gives MARK)."""
    runs = []
    for st, en in sorted(marks):
        st, en = max(0, st), min(c, en)
        if st >= en:
            continue
        if runs and st <= runs[-1][1]:
            runs[-1][1] = max(runs[-1][1], en)
        else:
            runs.append([st, en])
    if runs and runs[-1][1] == c:
        st = runs[-1][0]
        while st > 0 and len(text[st:c].encode("utf-8", "replace")) < len(MARK):
            st -= 1
        runs[-1][0] = st
        if len(runs) > 1 and runs[-2][1] >= st:
            runs[-2:] = [[runs[-2][0], c]]
    out, pos = [], 0
    for st, en in runs:
        out.append(text[pos:st])
        out.append(MARK)
        pos = en
    out.append(text[pos:c])
    return "".join(out)


_ESC_RUN = re.compile(r"(?:%[0-9A-Fa-f]{2})++")     # possessive: a plain `+` keeps a backtrack entry per escape
# Stretches of well-formed UTF-8 of one sequence length (exactly what the decoder accepts), by that length: from a
# clean decoder each of their characters comes from its own bytes, so a stretch maps back at a fixed stride.
_UTF8_RUNS = (
    (1, re.compile(rb"[\x00-\x7f]++")),
    (2, re.compile(rb"(?:[\xc2-\xdf][\x80-\xbf])++")),
    (3, re.compile(rb"(?:\xe0[\xa0-\xbf][\x80-\xbf]|[\xe1-\xec\xee\xef][\x80-\xbf]{2}|\xed[\x80-\x9f][\x80-\xbf])++")),
    (4, re.compile(rb"(?:\xf0[\x90-\xbf][\x80-\xbf]{2}|[\xf1-\xf3][\x80-\xbf]{3}|\xf4[\x80-\x8f][\x80-\xbf]{2})++")),
    (1, re.compile(rb"[\x80-\xc1\xf5-\xff]++")),     # bytes that never start a sequence: one U+FFFD each, at once
)


def _decode_run(m):
    return bytes.fromhex(m.group().replace("%", "")).decode("utf-8", "replace")


def unquote(text):
    """`urllib.parse.unquote(text)`, in memory a small multiple of the text (the stdlib splits the text into one
    object per escape): each maximal run of `%XX` escapes is decoded as UTF-8 with replacement and everything else
    is kept, written to one buffer. A literal character never continues a UTF-8 sequence, so this equals decoding
    each ASCII chunk whole, as the stdlib does (a test pins the equality)."""
    if "%" not in text:
        return text
    out, pos = io.StringIO(), 0
    for m in _ESC_RUN.finditer(text):
        out.write(text[pos:m.start()])
        out.write(_decode_run(m))
        pos = m.end()
    out.write(text[pos:])
    return out.getvalue()


def _unquote_map(text):
    """(unquote(text), origin) where origin(i) is the (start, end) range of `text` that decoded character i came
    from, exactly as a byte-by-byte UTF-8 decoder walk assigns them (the characters one decoder step emits share
    the range from the first byte it had not yet accounted for to the escape that completed them). None when the
    walk does not account for every decoded character (the caller fails closed).

    The map is compact: segments at a fixed stride (a literal run at 1; escapes decoding to well-formed UTF-8 at
    3 per byte of the sequence length, which also absorbs a run of single replacement characters) and, for a
    decoder step that emitted several characters, one shared range; three int arrays, with `origin`
    bisecting them, so only the indices asked for (span endpoints) are ever computed; the decoded text is written
    to one buffer, never held as a list of pieces."""
    tc = "i" if len(text) < 2 ** 31 else "q"
    seg_d, seg_a, seg_s = array(tc), array(tc), array(tc)
    # a segment from decoded index D: S > 0 maps D + k to (A + S*k, A + S*k + S); S < 0 maps each of its
    # characters to (A, A - S)
    out, d, pos = io.StringIO(), 0, 0

    def add(dd, a, stride):
        if seg_d and stride > 0 and seg_s[-1] == stride and a == seg_a[-1] + stride * (dd - seg_d[-1]):
            return              # the previous segment already maps it
        seg_d.append(dd)
        seg_a.append(a)
        seg_s.append(stride)

    for m in _ESC_RUN.finditer(text):
        if m.start() > pos:
            add(d, pos, 1)
            out.write(text[pos:m.start()])
            d += m.start() - pos
        run_bytes = bytes.fromhex(m.group().replace("%", ""))     # unquote_to_bytes of an all-escape run
        if run_bytes.isascii():     # the common case: one character per escape
            add(d, m.start(), 3)
            out.write(run_bytes.decode("ascii"))
            d += len(run_bytes)
            pos = m.end()
            continue
        chars = run_bytes.decode("utf-8", "replace")
        dec = None                  # made only when a byte needs the decoder walked step by step
        o0, n, j, start, got_n = m.start(), len(run_bytes), 0, None, 0
        while j < n:
            if start is None and (dec is None or not dec.buffer):
                k = 0
                for width, rx in _UTF8_RUNS:
                    r = rx.match(run_bytes, j)
                    if r:
                        k = r.end()
                        add(d + got_n, o0 + 3 * j, 3 * width)
                        got_n += (k - j) // width
                        j = k
                        break
                if k:
                    continue
            i = o0 + 3 * j
            if start is None:
                start = i
            if dec is None:
                dec = codecs.getincrementaldecoder("utf-8")("replace")
            got = len(dec.decode(run_bytes[j:j + 1]))
            if got == 1:
                add(d + got_n, start, i + 3 - start)
            elif got:
                add(d + got_n, start, start - i - 3)
            if got:
                got_n += got
                start = None
            j += 1
        got = len(dec.decode(b"", final=True)) if dec is not None else 0
        if got:
            a = start if start is not None else m.end() - 3
            add(d + got_n, a, (m.end() - a) * (1 if got == 1 else -1))
            got_n += got
        if got_n != len(chars):
            return None
        out.write(chars)
        d += got_n
        pos = m.end()
    if len(text) > pos:
        add(d, pos, 1)
        out.write(text[pos:])
    dec_text = out.getvalue()

    def origin(i):
        j = bisect.bisect_right(seg_d, i) - 1
        stride = seg_s[j]
        if stride < 0:
            return (seg_a[j], seg_a[j] - stride)
        a = seg_a[j] + stride * (i - seg_d[j])
        return (a, a + stride)

    return dec_text, origin


_CACHE = OrderedDict()
_CACHE_LOCK = threading.Lock()
_CACHE_SIZE = 8


class StreamScanner:
    """Scans a byte stream fed in chunks and stops at the first form. Every byte `feed` returns is safe to send:
    the last `longest form - 1` bytes are held back until more data shows they cannot start a form. A stream that
    starts inside a form (a range request) or, with `finish(cut=True)`, is cut inside one is a hit once the
    overlap is MIN_LEN or more bytes. An over-budget masker is a hit at once."""

    def __init__(self, masker):
        self._m = masker
        self._forms = masker._bforms
        self._bindex = masker.byte_index
        # a form may arrive fully percent-encoded (3 bytes per byte): hold enough to see all of it
        self._hold = 3 * max((len(f) for f in self._forms), default=1) - 1
        self._tail = b""
        self._head = b""            # the first `hold` bytes, for the leading-suffix check
        self._head_done = False
        self._hit = masker.over_budget

    def _starts_in_form(self, head):
        return starts_in_form_dec(self._forms, head)

    def _ends_in_form(self, tail):
        return ends_in_form_dec(self._forms, tail)

    def _fail(self):
        self._hit, self._tail, self._head = True, b"", b""
        return None

    def feed(self, chunk):
        if self._hit:
            return None
        window = self._tail + chunk
        if _forms_in(self._bindex, window):
            return self._fail()
        if not self._head_done:
            self._head = (self._head + chunk)[:self._hold]
            if len(self._head) >= self._hold:
                self._head_done = True
                if self._starts_in_form(self._head.lower()):
                    return self._fail()
        n = len(window) - self._hold
        if n <= 0:
            self._tail = window
            return b""
        self._tail = window[n:]
        return window[:n]

    def finish(self, cut):
        """The held tail when the stream is clean, else None."""
        if self._hit:
            return None
        if not self._head_done and self._starts_in_form(self._head.lower()):
            return self._fail()
        if cut and self._ends_in_form(self._tail.lower()):
            return self._fail()
        out, self._tail = self._tail, b""
        return out


class RefusedBody(Exception):
    """An in-memory response that is never shown. Carries no text; `refused` is the audit word and `label` the
    errclass label (both fixed)."""
    refused = label = ""
    status = 0


class CredentialInBody(RefusedBody):
    """A binary (non-UTF-8) body that holds a credential form."""
    refused, label = "credential_in_binary", "credential_in_response"


class EncodedBody(RefusedBody):
    """A response with a Content-Encoding other than identity: its bytes cannot be matched against the forms."""
    refused, label = "encoded_response", "encoded_response"


def check_encoding(headers):
    """Raise EncodedBody when `headers` (every (name, value) of the message, repeats included) has a
    Content-Encoding that is not `identity` or a Transfer-Encoding other than chunked/identity. The broker never sends Accept-Encoding, so a well-behaved upstream never compresses."""
    for k, v in headers:
        k, v = k.lower(), str(v).strip().lower()
        if k == "content-encoding" and v != "identity":
            raise EncodedBody()
        if k == "transfer-encoding" and any(t.strip() not in ("chunked", "identity") for t in v.split(",")):
            raise EncodedBody()


def binary_hit(masker, raw, cut):
    """True when `raw` (read past `cut` when len(raw) > cut) cannot be shown as bytes: a form anywhere in it, a
    body that starts inside a form, or a cut that ends inside one (MIN_LEN+ overlap, percent-decoded too)."""
    return (masker.hit_in_bytes(raw) or starts_in_form_dec(masker._bforms, raw.lower())
            or (len(raw) > cut and ends_in_form_dec(masker._bforms, raw[:cut].lower())))


def _dec_map(buf):
    """(urllib.parse.unquote_to_bytes(buf), starts, ends): starts[j]/ends[j] bound the bytes of `buf` that decoded
    byte j came from (one byte, or a three-byte escape). None when the walk does not reproduce unquote_to_bytes
    (the caller fails closed)."""
    out, starts, ends, i, n = bytearray(), array("q"), array("q"), 0, len(buf)
    while i < n:
        if buf[i] == 0x25 and i + 2 < n and buf[i + 1] in _HEX and buf[i + 2] in _HEX:
            out.append(int(buf[i + 1:i + 3], 16))
            starts.append(i)
            ends.append(i + 3)
            i += 3
        else:
            out.append(buf[i])
            starts.append(i)
            ends.append(i + 1)
            i += 1
    out = bytes(out)
    if out != urllib.parse.unquote_to_bytes(buf):
        return None
    return out, starts, ends


def _views(seg, off):
    """`seg` (lowercase bytes found at index `off` of a buffer) as is and, when it holds a `%`, percent-decoded:
    (sequence, start of decoded index i in the buffer, end of decoded index j - 1 in the buffer); None when the
    decoded view cannot be mapped back."""
    out = [(seg, lambda i: off + i, lambda j: off + j)]
    if b"%" in seg:
        m = _dec_map(seg)
        if m is None:
            return None
        dec, st, en = m
        out.append((dec.lower(), lambda i: off + st[i], lambda j: off + en[j - 1]))
    return out


def stream_spans(forms, buf, tail=True, lead=False):
    """What a stream of frames must not hand over around a frame boundary, as (spans, lead_end) in indices of
    `buf` (the bytes as received, any case; `forms` lowercase bytes): spans are every whole form and, with `tail`
    (the buffer ends where the stream does so far), a trailing MIN_LEN+ proper prefix of one; with `lead` (the
    buffer begins where the stream does) lead_end is the end of the longest leading MIN_LEN+ proper suffix of one
    (0 when there is none). Each is found ASCII case-insensitively, as is and percent-decoded (decoded spans mapped
    back to the escapes they came from), a prefix also without a trailing `%`/`%X` and a suffix also without one or
    two leading hex digits, as `ends_in_form_dec` / `starts_in_form_dec` do. A buffer whose decoding cannot be
    mapped back is one span over all of it."""
    low = buf.lower()
    whole = [(0, len(buf))]
    views = _views(low, 0)
    if views is None:
        return whole, len(buf)
    spans = []
    for seq, s, e in views:
        for f in forms:
            i = seq.find(f)
            while i >= 0:
                spans.append((s(i), e(i + len(f))))
                if len(spans) > MAX_SPANS:
                    return whole, len(buf)
                i = seq.find(f, i + 1)
    if tail:
        st = tail_prefix_start(forms, low)
        if st is not None:
            spans.append((st, len(buf)))
    lead_end = 0
    if lead:
        cands = [(low, 0)]
        if low[:1] and low[0] in _HEX:
            cands.append((low[1:], 1))
            if low[1:2] and low[1] in _HEX:
                cands.append((low[2:], 2))
        for c, off in cands:
            vs = _views(c, off)
            if vs is None:
                return whole, len(buf)
            for seq, _, e in vs:
                k = _suffix_len(forms, seq)
                if k:
                    lead_end = max(lead_end, e(k))
    return spans, lead_end


def tail_prefix_start(forms, buf):
    """Index into `buf` (bytes) where the earliest trailing MIN_LEN+ proper prefix of any (lowercase) form begins,
    ASCII case-insensitively, as is or percent-decoded (mapped back to the escapes it came from), also with a
    trailing `%`/`%X` (an escape cut in two) left out, as `ends_in_form_dec` reads it; None when there is none,
    0 when the decoding cannot be mapped back (all of it)."""
    low = buf.lower()
    cands = [low]
    m = _OPEN_ESCAPE.search(low)
    if m:
        cands.append(low[:m.start()])
    best = None
    for c in cands:
        vs = _views(c, 0)
        if vs is None:
            return 0
        for seq, s, _ in vs:
            k = _prefix_len(forms, seq)
            if k:
                st = s(len(seq) - k)
                best = st if best is None else min(best, st)
    return best


def _prefix_len(forms, seq):
    """Length of the longest MIN_LEN+ proper prefix of any form that `seq` ends in (0 when none)."""
    best = 0
    for f in forms:
        for k in range(min(len(f) - 1, len(seq)), max(MIN_LEN, best + 1) - 1, -1):
            if seq.endswith(f[:k]):
                best = k
                break
    return best


def _suffix_len(forms, seq):
    """Length of the longest MIN_LEN+ proper suffix of any form that `seq` begins with (0 when none)."""
    best = 0
    for f in forms:
        for k in range(min(len(f) - 1, len(seq)), max(MIN_LEN, best + 1) - 1, -1):
            if seq.startswith(f[-k:]):
                best = k
                break
    return best


class FrameGuard:
    """The cross-frame rule for one WebSocket session (text and binary frames share it): ONE rolling buffer of the
    last `window` raw bytes the upstream sent (a text frame as its UTF-8 bytes), so a secret split over any number
    of frames, of either type, is seen whole. A frame is judged on buffer + frame; only a hit that reaches into the
    new frame counts (one lying wholly in earlier bytes was dealt with when they arrived):
    * `binary_withheld`: a whole form, a trailing MIN_LEN+ prefix of one, or (at the start of the stream) a leading
      MIN_LEN+ suffix of one, as is or percent-decoded, reaching into the frame. So of one occurrence of a form sent
      without other bytes inside it, however it is split over frames of either type, at most its first MIN_LEN - 1
      bytes (decoded, for a percent-encoded one) reach the agent; the frames carrying the rest are withheld or
      masked. Pieces of a secret separated by other bytes are not an occurrence and are not matched.
    * `text_head_hit`: the same, for a span that began before this frame (and before the text still held back,
      which the text masker handles itself) and runs into it; the caller masks the head window.
    `push` records every frame's bytes, withheld ones included (they are still upstream bytes for matching). The
    buffer is never shown, logged or audited."""

    def __init__(self, masker):
        self.m = masker
        self.forms = masker._bforms
        self.window = masker._partial_window()
        self.buf = b""
        self.seen = 0

    def _spans(self, raw):
        lead = self.seen == len(self.buf)           # the buffer still holds the whole stream
        return stream_spans(self.forms, self.buf + raw[:self.window], tail=len(raw) <= self.window, lead=lead)

    def binary_withheld(self, raw):
        if self.m.over_budget:
            return True
        if not raw or not self.forms:
            return False
        if self.m.hit_in_bytes(raw):
            return True
        b = len(self.buf)
        spans, lead_end = self._spans(raw)
        if lead_end > b or any(en > b for _, en in spans):
            return True
        return len(raw) > self.window and ends_in_form_dec(self.forms, raw[-self.window:].lower())

    def text_head_hit(self, data, held=0):
        """True when a span that began before this text frame (and before the last `held` bytes of the buffer, the
        text the caller still holds back) runs into it."""
        if not data or not self.forms or self.m.over_budget:
            return False
        b = len(self.buf)
        spans, lead_end = self._spans(data)
        return lead_end > b or any(st < b - held and en > b for st, en in spans)

    def push(self, raw):
        self.seen += len(raw)
        self.buf = (self.buf + raw[-self.window:])[-self.window:]


def response_body(masker, raw, cut, limit):
    """The agent-facing shape of one in-memory response body (`raw` was read with a read limit of `limit` bytes,
    cut + margin).

    A body that decodes as UTF-8 is text: `{"body": str}`, masked and cut by `Masker.body`. Anything else is
    binary: `{"body_b64": str}` with the exact bytes cut at `cut`, refused (CredentialInBody) when any
    credential form occurs in it, as is or percent-decoded, or when it starts inside a form or the cut ends
    inside one (overlap of MIN_LEN bytes or more, as StreamScanner does): a binary cannot be masked without
    corrupting it. Always `truncated` (more bytes were sent than `cut`) and `body_bytes` (what the agent
    receives). The text decision is strict at a real end of data; only a read that stopped at `limit` may end
    inside a multi-byte character and still be text."""
    more = len(raw) > cut
    try:
        codecs.getincrementaldecoder("utf-8")().decode(raw, final=len(raw) < limit)
        text = True
    except UnicodeDecodeError:
        text = False
    if text:
        body = masker.body(raw, cut)
        return {"body": body, "truncated": more, "body_bytes": len(body.encode("utf-8"))}
    kept = raw[:cut]
    if binary_hit(masker, raw, cut):
        raise CredentialInBody()
    return {"body_b64": base64.b64encode(kept).decode("ascii"), "truncated": more, "body_bytes": len(kept)}


def var_is_secret(ref):
    """Whether a credential variable's value is masked in responses: every variable except a username field and
    one marked `"secret": false`. One rule for the broker's masking and the credential editor's widening check.
    A malformed reference (not an object) counts as secret: fail closed."""
    if not isinstance(ref, dict):
        return True
    return ref.get("field") != "username" and ref.get("secret", True) is not False


def get_masker(values):
    """A Masker for these values, from a small LRU keyed by the set of values (building forms is the costly
    part; the key holds secrets in memory exactly as long as the broker already does)."""
    key = tuple(sorted({v for v in values if isinstance(v, str) and _blen(v) >= MIN_LEN}))
    with _CACHE_LOCK:
        m = _CACHE.get(key)
        if m is not None:
            _CACHE.move_to_end(key)
            return m
    m = Masker(key)
    with _CACHE_LOCK:
        _CACHE[key] = m
        while len(_CACHE) > _CACHE_SIZE:
            _CACHE.popitem(last=False)
    return m


def mask_values(text, values):
    return get_masker(values).mask(text)


def strip_one_newline(value):
    """A credential pasted into a vault field often ends in one newline; that is never part of a header
    or URL value. Exactly one trailing CRLF or LF is removed (fields and the local store keep it)."""
    if not isinstance(value, str):
        return value
    if value.endswith("\r\n"):
        return value[:-2]
    return value[:-1] if value.endswith("\n") else value
