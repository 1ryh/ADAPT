"""De-obfuscation passes for script samples (used by the ``script`` plugin).

Everything here is pure text processing - nothing is ever executed.
"""

from __future__ import annotations

import ast
import base64
import binascii
import gzip
import operator
import re
import zlib
from typing import Callable, Optional

# --------------------------------------------------------------------------
# text helpers
# --------------------------------------------------------------------------


def decode_text(data: bytes) -> str:
    """Script bytes -> text (BOM, BOM-less UTF-16LE, UTF-8, cp1252)."""
    if data.startswith(b"\xef\xbb\xbf"):
        return data[3:].decode("utf-8", "replace")
    if data.startswith((b"\xff\xfe", b"\xfe\xff")):
        return data[2:].decode("utf-16-le" if data[:2] == b"\xff\xfe" else "utf-16-be", "replace")
    if len(data) >= 4 and data[1:8:2].count(0) >= 3 and data[0] != 0:
        return data.decode("utf-16-le", "replace")
    try:
        return data.decode("utf-8")
    except UnicodeDecodeError:
        return data.decode("cp1252", "replace")


def printable_ratio(text: str) -> float:
    if not text:
        return 0.0
    ok = sum(1 for c in text if c.isprintable() or c in "\r\n\t")
    return ok / len(text)


def bytes_to_text(raw: bytes) -> Optional[str]:
    """Decoded payload bytes -> text when they look like text (UTF-16LE or 8-bit), else None."""
    if not raw:
        return None
    if len(raw) >= 4 and raw[1::2].count(0) >= len(raw) // 2 * 0.8:
        text = raw.decode("utf-16-le", "replace")
        if printable_ratio(text) >= 0.85:
            return text
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        text = raw.decode("latin-1")
    return text if printable_ratio(text) >= 0.85 else None


def decompress(raw: bytes) -> Optional[bytes]:
    """gzip / zlib / raw deflate -> bytes (None when not compressed)."""
    for fn in (lambda b: gzip.decompress(b) if b[:2] == b"\x1f\x8b" else None,
               lambda b: zlib.decompress(b) if b[:1] == b"\x78" else None,
               lambda b: zlib.decompressobj(-15).decompress(b, 8 * 1024 * 1024)):
        try:
            out = fn(raw)
        except Exception:
            out = None
        if out:
            return out
    return None


def b64decode(blob: str) -> Optional[bytes]:
    s = re.sub(r"\s+", "", blob)
    if len(s) % 4:
        s += "=" * (4 - len(s) % 4)
    try:
        return base64.b64decode(s, validate=True)
    except (binascii.Error, ValueError):
        return None


_ALLOWED_OPS = {ast.Add: operator.add, ast.Sub: operator.sub, ast.Mult: operator.mul,
                ast.FloorDiv: operator.floordiv, ast.Div: operator.floordiv, ast.Mod: operator.mod,
                ast.BitXor: operator.xor}


def safe_int(expr: str) -> Optional[int]:
    """Evaluate a small integer expression (``72``, ``&H48``, ``0x48``, ``80-8``, ``9*8``) without eval()."""
    expr = expr.strip()
    expr = re.sub(r"&H([0-9A-Fa-f]+)&?", lambda m: str(int(m.group(1), 16)), expr)
    expr = expr.replace("\\", "//")
    if not expr or len(expr) > 60 or not re.fullmatch(r"[0-9xXa-fA-F\s+\-*/%^()]+", expr):
        return None
    try:
        node = ast.parse(expr, mode="eval").body
    except SyntaxError:
        return None

    def ev(n) -> int:
        if isinstance(n, ast.Constant) and isinstance(n.value, int):
            return n.value
        if isinstance(n, ast.UnaryOp) and isinstance(n.op, ast.USub):
            return -ev(n.operand)
        if isinstance(n, ast.BinOp) and type(n.op) in _ALLOWED_OPS:
            right = ev(n.right)
            if isinstance(n.op, (ast.FloorDiv, ast.Div, ast.Mod)) and right == 0:
                raise ValueError("division by zero")
            return _ALLOWED_OPS[type(n.op)](ev(n.left), right)
        raise ValueError("unsupported")

    try:
        value = ev(node)
    except (ValueError, TypeError, OverflowError, RecursionError):
        return None
    return value if 0 <= value <= 0x10FFFF else None


def _chr(code: Optional[int]) -> Optional[str]:
    if code is None:
        return None
    try:
        return chr(code)
    except (ValueError, OverflowError):
        return None


def quote(value: str, style: str) -> str:
    """Re-quote decoded text as a literal of the script language."""
    if style == "vbs":
        return '"' + value.replace('"', '""') + '"'
    if style == "ps":
        return "'" + value.replace("'", "''") + "'"
    return '"' + (value.replace("\\", "\\\\").replace('"', '\\"').replace("\n", "\\n").replace("\r", "\\r")) + '"'


# --------------------------------------------------------------------------
# inline passes: each returns the transformed text or None when nothing changed
# --------------------------------------------------------------------------

_NUM = r"(?:&H[0-9A-Fa-f]+&?|0x[0-9A-Fa-f]+|\d+)(?:\s*[-+*/\\%^]\s*(?:&H[0-9A-Fa-f]+&?|0x[0-9A-Fa-f]+|\d+))*"
_VBS_CHR_RE = re.compile(r"\b(?:ChrW|ChrB|Chr)\$?\s*\(\s*(" + _NUM + r")\s*\)", re.IGNORECASE)
_VBS_CHR_CHAIN_RE = re.compile(r"\"(?:[^\"\n]|\"\")*\"(?:\s*[&+]\s*\"(?:[^\"\n]|\"\")*\")+")
_PS_CHAR_RE = re.compile(r"\[char\]\s*\(?\s*(" + _NUM + r")\s*\)?", re.IGNORECASE)
_JS_FCC_RE = re.compile(r"String\.fromCharCode\s*\(\s*((?:" + _NUM + r")(?:\s*,\s*(?:" + _NUM + r"))*)\s*\)",
                        re.IGNORECASE)
_PS_CHAR_ARRAY_RE = re.compile(
    r"(?:-join\s*)?\(?\s*\[char\[\]\]\s*\(\s*((?:" + _NUM + r")(?:\s*,\s*(?:" + _NUM + r"))+)\s*\)\s*\)?"
    r"(?:\s*-join\s*(?:''|\"\"))?", re.IGNORECASE)
_PS_FOREACH_CHAR_RE = re.compile(
    r"(?:-join\s*)?\(\s*\(?\s*((?:" + _NUM + r")(?:\s*,\s*(?:" + _NUM + r"))+)\s*\)?\s*\|\s*"
    r"(?:%|foreach(?:-object)?)\s*\{\s*\[char\]\s*\(?\s*\$_\s*(?:-bxor\s*(" + _NUM + r"))?\s*\)?\s*\}\s*\)"
    r"(?:\s*-join\s*(?:''|\"\"))?", re.IGNORECASE)
_DQ_CONCAT_RE = re.compile(r"\"((?:[^\"\n\\`]|\"\")*)\"\s*[+&]\s*\"((?:[^\"\n\\`]|\"\")*)\"")
_SQ_CONCAT_RE = re.compile(r"'((?:[^'\n]|'')*)'\s*\+\s*'((?:[^'\n]|'')*)'")
_PS_FORMAT_RE = re.compile(
    r"\(\s*([\"'])((?:(?!\1).)*?\{\d+\}(?:(?!\1).)*?)\1\s*-f\s*((?:'(?:[^']|'')*'|\"[^\"]*\")"
    r"(?:\s*,\s*(?:'(?:[^']|'')*'|\"[^\"]*\"))*)\s*\)", re.IGNORECASE | re.DOTALL)
_LIT = r"(?:'((?:[^']|'')*)'|\"((?:[^\"]|\"\")*)\")"
_REPLACE_METHOD_RE = re.compile(r"\(?\s*" + _LIT + r"\s*\)?\s*\.replace\s*\(\s*" + _LIT + r"\s*,\s*" + _LIT + r"\s*\)",
                                re.IGNORECASE)
_REPLACE_OP_RE = re.compile(r"\(?\s*" + _LIT + r"\s*\)?\s*-c?replace\s*" + _LIT + r"\s*,\s*" + _LIT, re.IGNORECASE)
_VBS_REPLACE_RE = re.compile(r"\bReplace\s*\(\s*\"((?:[^\"]|\"\")*)\"\s*,\s*\"((?:[^\"]|\"\")*)\"\s*,\s*"
                             r"\"((?:[^\"]|\"\")*)\"\s*\)", re.IGNORECASE)
_JS_REPLACE_RE = re.compile(r"" + _LIT + r"\s*\.replace\s*\(\s*/((?:[^/\\\n]|\\.)+)/([gimsu]*)\s*,\s*" + _LIT + r"\s*\)")
_SPLIT_JOIN_RE = re.compile(r"" + _LIT + r"\s*\.split\s*\(\s*" + _LIT + r"\s*\)\s*\.join\s*\(\s*" + _LIT + r"\s*\)")
_VBS_REVERSE_RE = re.compile(r"\bStrReverse\s*\(\s*\"((?:[^\"]|\"\")*)\"\s*\)", re.IGNORECASE)
_JS_REVERSE_RE = re.compile(r"" + _LIT + r"\s*\.split\s*\(\s*(?:''|\"\")\s*\)\s*\.reverse\s*\(\s*\)\s*"
                            r"\.join\s*\(\s*(?:''|\"\")\s*\)")
_PS_REVERSE_RE = re.compile(r"(?:-join\s*)?\(?\s*\(?\s*" + _LIT + r"\s*\)?\s*\[\s*-1\s*\.\.\s*-?\s*\(?[^\]\n]{1,40}\]\s*\)?"
                            r"(?:\s*-join\s*(?:''|\"\"))?", re.IGNORECASE)
_HEX_ESC_RE = re.compile(r"\\x([0-9A-Fa-f]{2})|\\u([0-9A-Fa-f]{4})|\\u\{([0-9A-Fa-f]{1,6})\}")
_PCT_ESC_RE = re.compile(r"%u([0-9A-Fa-f]{4})|%([0-9A-Fa-f]{2})")
_UNESCAPE_CALL_RE = re.compile(r"\b(?:unescape|decodeURIComponent|decodeURI)\s*\(\s*" + _LIT + r"\s*\)",
                               re.IGNORECASE)
_PS_TICK_RE = re.compile(r"`(?=[A-Za-z0-9\-.:\\/])(?![0abefnrtv](?![A-Za-z]))")
_CARET_RE = re.compile(r"\^(?=[^\r\n])")


def _lit(m: re.Match, idx: int) -> str:
    """Value of the ``_LIT`` alternative starting at group ``idx`` (single or double quoted)."""
    single, double = m.group(idx), m.group(idx + 1)
    if single is not None:
        return single.replace("''", "'")
    return (double or "").replace('""', '"')


def pass_char_codes(text: str, style: str) -> Optional[str]:
    """Chr()/ChrW() (VBS), [char]N (PowerShell), String.fromCharCode (JS) -> literals."""
    out = text
    chr_style = "vbs" if style in ("vbs", "bat") else "js"   # Python chr() uses JS-like escaping

    def vbs(m: re.Match) -> str:
        c = _chr(safe_int(m.group(1)))
        return quote(c, chr_style) if c is not None else m.group(0)

    def ps(m: re.Match) -> str:
        c = _chr(safe_int(m.group(1)))
        return quote(c, "ps") if c is not None else m.group(0)

    def fcc(m: re.Match) -> str:
        chars = [_chr(safe_int(x)) for x in re.split(r"\s*,\s*", m.group(1).strip())]
        if any(c is None for c in chars):
            return m.group(0)
        return quote("".join(chars), "js")

    def ps_array(m: re.Match) -> str:
        chars = [_chr(safe_int(x)) for x in re.split(r"\s*,\s*", m.group(1).strip())]
        if any(c is None for c in chars):
            return m.group(0)
        return quote("".join(chars), "ps")

    def ps_foreach(m: re.Match) -> str:
        key = safe_int(m.group(2)) if m.group(2) else 0
        codes = [safe_int(x) for x in re.split(r"\s*,\s*", m.group(1).strip())]
        if key is None or any(c is None for c in codes):
            return m.group(0)
        chars = [_chr(c ^ key) for c in codes]
        if any(c is None for c in chars):
            return m.group(0)
        return quote("".join(chars), "ps")

    if "chr" in out.lower():
        out = _VBS_CHR_RE.sub(vbs, out)
    if "[char" in out.lower():
        out = _PS_FOREACH_CHAR_RE.sub(ps_foreach, out)
        out = _PS_CHAR_ARRAY_RE.sub(ps_array, out)
        out = _PS_CHAR_RE.sub(ps, out)
    if "fromcharcode" in out.lower():
        out = _JS_FCC_RE.sub(fcc, out)
    return out if out != text else None


def pass_concat(text: str, style: str) -> Optional[str]:
    """Merge adjacent literals joined with ``+`` / ``&``."""
    out = text
    for _ in range(200):
        new = _DQ_CONCAT_RE.sub(lambda m: '"' + m.group(1) + m.group(2) + '"', out)
        if style != "vbs":
            new = _SQ_CONCAT_RE.sub(lambda m: "'" + m.group(1) + m.group(2) + "'", new)
        if new == out:
            break
        out = new
    return out if out != text else None


def pass_format(text: str, style: str) -> Optional[str]:
    """PowerShell ``("{1}{0}" -f 'b','a')``."""
    if "-f" not in text.lower():
        return None

    def fmt(m: re.Match) -> str:
        args = [a[1:-1].replace("''", "'") if a.startswith("'") else a[1:-1]
                for a in re.findall(r"'(?:[^']|'')*'|\"[^\"]*\"", m.group(3))]
        try:
            value = re.sub(r"\{(\d+)\}", lambda x: args[int(x.group(1))], m.group(2))
        except (IndexError, ValueError):
            return m.group(0)
        return quote(value, "ps")

    out = _PS_FORMAT_RE.sub(fmt, text)
    return out if out != text else None


def pass_replace(text: str, style: str) -> Optional[str]:
    """``.Replace('x','y')``, ``-replace 'x','y'``, VBS ``Replace(s, a, b)``, JS ``.replace(/x/g, 'y')``."""
    if "replace" not in text.lower() and ".split" not in text.lower():
        return None
    q = "vbs" if style == "vbs" else ("ps" if style == "ps" else "js")

    def method(m: re.Match) -> str:
        return quote(_lit(m, 1).replace(_lit(m, 3), _lit(m, 5)), q)

    def op(m: re.Match) -> str:
        try:
            return quote(re.sub(_lit(m, 3), _lit(m, 5).replace("$", "\\$"), _lit(m, 1), flags=re.IGNORECASE), q)
        except re.error:
            return quote(_lit(m, 1).replace(_lit(m, 3), _lit(m, 5)), q)

    def vbs(m: re.Match) -> str:
        src, old, new = (g.replace('""', '"') for g in m.groups())
        return quote(src.replace(old, new) if old else src, "vbs")

    def js(m: re.Match) -> str:
        flags = re.IGNORECASE if "i" in m.group(4) else 0
        try:
            value = re.sub(m.group(3), _lit(m, 5).replace("\\", "\\\\"), _lit(m, 1),
                           count=0 if "g" in m.group(4) else 1, flags=flags)
        except re.error:
            return m.group(0)
        return quote(value, "js")

    def split_join(m: re.Match) -> str:
        sep = _lit(m, 3)
        return quote(_lit(m, 1).replace(sep, _lit(m, 5)) if sep else m.group(0), q)

    out = _REPLACE_METHOD_RE.sub(method, text)
    if style == "ps":
        out = _REPLACE_OP_RE.sub(op, out)
    if style == "vbs":
        out = _VBS_REPLACE_RE.sub(vbs, out)
    if style == "js":
        out = _JS_REPLACE_RE.sub(js, out)
        out = _SPLIT_JOIN_RE.sub(split_join, out)
    return out if out != text else None


def pass_reverse(text: str, style: str) -> Optional[str]:
    """StrReverse("..."), "...".split("").reverse().join(""), -join ('...'[-1..-N])."""
    out = text
    if style == "vbs" and "strreverse" in out.lower():
        out = _VBS_REVERSE_RE.sub(lambda m: quote(m.group(1).replace('""', '"')[::-1], "vbs"), out)
    if style == "js" and ".reverse" in out:
        out = _JS_REVERSE_RE.sub(lambda m: quote(_lit(m, 1)[::-1], "js"), out)
    if style == "ps" and "[-1" in out.replace(" ", ""):
        out = _PS_REVERSE_RE.sub(lambda m: quote(_lit(m, 1)[::-1], "ps"), out)
    return out if out != text else None


def pass_escapes(text: str, style: str) -> Optional[str]:
    r"""``\x41`` / ``\u0041`` escapes (JS) and ``unescape('%41%u0042')``."""
    out = text
    if style == "js" and len(_HEX_ESC_RE.findall(out)) >= 4:
        def esc(m: re.Match) -> str:
            code = int(m.group(1) or m.group(2) or m.group(3), 16)
            c = _chr(code)
            if c is None or c in "\"'\\" or code < 0x20:
                return m.group(0)
            return c
        out = _HEX_ESC_RE.sub(esc, out)
    if "escape" in out.lower() or "decodeuri" in out.lower():
        def unesc(m: re.Match) -> str:
            value = _PCT_ESC_RE.sub(lambda x: _chr(int(x.group(1) or x.group(2), 16)) or x.group(0), _lit(m, 1))
            return quote(value, "js")
        out = _UNESCAPE_CALL_RE.sub(unesc, out)
    return out if out != text else None


def pass_ticks(text: str, style: str) -> Optional[str]:
    """PowerShell backtick escapes inside identifiers (``I`E`X``)."""
    if style != "ps" or "`" not in text:
        return None
    out = _PS_TICK_RE.sub("", text)
    return out if out != text else None


def pass_carets(text: str, style: str) -> Optional[str]:
    """Batch caret escapes (``p^o^w^e^r^s^h^e^l^l``)."""
    if style != "bat" or "^" not in text:
        return None
    out = _CARET_RE.sub("", text)
    return out if out != text else None


_SET_RE = re.compile(r"(?im)^\s*@?set\s+(?:/a\s+)?\"?([A-Za-z_$#@][\w$#@.\-]{0,40})=([^\r\n]*?)\"?\s*$")
_VAR_RE = re.compile(r"%([A-Za-z_$#@][\w$#@.\-]{0,40})(?::(?:~(-?\d+)(?:,(-?\d+))?|([^%=]*)=([^%]*)))?%|"
                     r"!([A-Za-z_$#@][\w$#@.\-]{0,40})!")


def pass_batch_vars(text: str, style: str) -> Optional[str]:
    """Substitute variables defined with ``set`` (incl. ``%v:~s,l%`` and ``%v:a=b%``)."""
    if style != "bat" or "%" not in text and "!" not in text:
        return None
    env = {m.group(1).lower(): m.group(2) for m in _SET_RE.finditer(text)}
    if not env:
        return None

    def sub(m: re.Match) -> str:
        name = (m.group(1) or m.group(6) or "").lower()
        if name not in env:
            return m.group(0)
        value = env[name]
        if m.group(2) is not None:
            start = int(m.group(2))
            length = int(m.group(3)) if m.group(3) is not None else None
            if start < 0:
                start = max(0, len(value) + start)
            if length is None:
                return value[start:]
            return value[start:start + length] if length >= 0 else value[start:len(value) + length]
        if m.group(4) is not None:
            old = m.group(4)
            return value.replace(old, m.group(5)) if old else value
        return value

    out = text
    for _ in range(5):
        lines = []
        for line in out.splitlines(keepends=True):
            if _SET_RE.match(line):
                lines.append(line)  # keep definitions readable
            else:
                lines.append(_VAR_RE.sub(sub, line))
        new = "".join(lines)
        if new == out:
            break
        out = new
    return out if out != text else None


INLINE_PASSES: list[tuple[str, Callable[[str, str], Optional[str]]]] = [
    ("caret_removal", pass_carets),
    ("batch_variables", pass_batch_vars),
    ("backtick_removal", pass_ticks),
    ("char_codes", pass_char_codes),
    ("escape_sequences", pass_escapes),
    ("string_concat", pass_concat),
    ("format_operator", pass_format),
    ("replace", pass_replace),
    ("string_reversal", pass_reverse),
]


def deobfuscate(text: str, style: str, max_chars: int, rounds: int = 12) -> tuple[str, list[str]]:
    """Apply the inline passes until nothing changes. Returns ``(text, methods_used)``."""
    methods: list[str] = []
    out = text
    for _ in range(rounds):
        changed = False
        for name, fn in INLINE_PASSES:
            try:
                new = fn(out, style)
            except (re.error, RecursionError, MemoryError, ValueError, IndexError):
                new = None
            if new is not None and new != out:
                out = new[:max_chars * 2]
                changed = True
                if name not in methods:
                    methods.append(name)
        if not changed:
            break
    return out, methods


# --------------------------------------------------------------------------
# payload decoders: return [(method, decoded_text)]
# --------------------------------------------------------------------------

_ENC_CMD_RE = re.compile(r"(?i)(?:^|[\s\"'])[-/](?:e|ec|en|enc|enco|encod|encode|encoded|encodedc\w*)\s+[\"']?"
                         r"([A-Za-z0-9+/]{16,}={0,2})")
_FROM_B64_RE = re.compile(r"(?i)FromBase64String\s*\(\s*[\"']([A-Za-z0-9+/=\s]{16,})[\"']\s*\)")
_ATOB_RE = re.compile(r"(?i)\batob\s*\(\s*[\"']([A-Za-z0-9+/=]{16,})[\"']\s*\)")
_PY_B64_RE = re.compile(r"(?i)b(?:64|32)?decode\s*\(\s*b?[\"']([A-Za-z0-9+/=]{16,})[\"']")
_QUOTED_B64_RE = re.compile(r"[\"']([A-Za-z0-9+/]{40,}={0,2})[\"']")
_QUOTED_HEX_RE = re.compile(r"[\"']((?:[0-9A-Fa-f]{2}){24,})[\"']")
_COMPRESS_HINT_RE = re.compile(r"(?i)GzipStream|DeflateStream|IO\.Compression|zlib\.decompress|gzip\.decompress|"
                               r"inflate")


def _payload_text(raw: bytes, compressed_hint: bool) -> tuple[Optional[str], str]:
    """Bytes recovered from an encoding -> (text, suffix describing extra steps)."""
    if raw[:2] == b"MZ":
        return f"[embedded PE executable, {len(raw)} bytes]", "+pe"
    if compressed_hint or raw[:2] == b"\x1f\x8b" or raw[:1] == b"\x78":
        inflated = decompress(raw)
        if inflated:
            if inflated[:2] == b"MZ":
                return f"[embedded PE executable, {len(inflated)} bytes]", "+inflate+pe"
            text = bytes_to_text(inflated)
            if text is not None:
                return text, "+gzip" if raw[:2] == b"\x1f\x8b" else "+deflate"
    return bytes_to_text(raw), ""


# -- strings handed to eval / Execute / Invoke-Expression ------------------------

_JS_LIT = r"(?:\"((?:[^\"\\\n]|\\.)*)\"|'((?:[^'\\\n]|\\.)*)')"
_VBS_LIT = r"\"((?:[^\"\n]|\"\")*)\""
_PS_LIT = r"(?:'((?:[^']|'')*)'|\"((?:[^\"`]|`.|\"\")*)\")"
_JS_ESC_RE = re.compile(r"\\(x[0-9A-Fa-f]{2}|u\{[0-9A-Fa-f]{1,6}\}|u[0-9A-Fa-f]{4}|.)", re.DOTALL)
_JS_SIMPLE_ESC = {"n": "\n", "r": "\r", "t": "\t", "b": "\b", "f": "\f", "v": "\v", "0": "\0"}
_PS_ESC_RE = re.compile(r"`(.)", re.DOTALL)
_PS_SIMPLE_ESC = {"n": "\n", "r": "\r", "t": "\t", "0": "\0", "a": "\a", "b": "\b", "f": "\f", "v": "\v"}

_JS_EVAL_LIT_RE = re.compile(r"\b(?:eval|Function|setTimeout|setInterval)\s*\(\s*" + _JS_LIT + r"\s*[,)]")
_JS_EVAL_VAR_RE = re.compile(r"\b(?:eval|Function|setTimeout|setInterval)\s*\(\s*([A-Za-z_$][\w$]*)\s*[,)]")
_JS_ASSIGN_RE = re.compile(r"(?<![\w$.])([A-Za-z_$][\w$]*)\s*=\s*" + _JS_LIT + r"\s*[;\n]")
_VBS_EXEC_LIT_RE = re.compile(r"(?im)\b(?:Execute(?:Global)?|Eval)\s*\(?\s*" + _VBS_LIT)
_VBS_EXEC_VAR_RE = re.compile(r"(?im)\b(?:Execute(?:Global)?|Eval)\s*\(?\s*([A-Za-z]\w*)\s*\)?\s*$")
_VBS_ASSIGN_RE = re.compile(r"(?im)^\s*(?:Set\s+)?([A-Za-z]\w*)\s*=\s*" + _VBS_LIT + r"\s*$")
_PS_IEX_LIT_RE = re.compile(r"(?i)(?:\bIEX\b|\bInvoke-Expression\b(?:\s+-Command)?|\[ScriptBlock\]::Create|"
                            r"\.InvokeScript)\s*\(?\s*" + _PS_LIT)
_PS_LIT_PIPE_RE = re.compile(r"(?i)" + _PS_LIT + r"\s*\)?\s*\|\s*(?:IEX|Invoke-Expression)\b")
_PS_IEX_VAR_RE = re.compile(r"(?i)(?:\bIEX\b|\bInvoke-Expression\b(?:\s+-Command)?|\[ScriptBlock\]::Create|"
                            r"\.InvokeScript)\s*\(?\s*\$([A-Za-z_]\w*)\b(?!\s*[.\[(])")
_PS_VAR_PIPE_RE = re.compile(r"(?i)\$([A-Za-z_]\w*)\s*\|\s*(?:IEX|Invoke-Expression)\b")
_PS_ASSIGN_RE = re.compile(r"(?i)\$([A-Za-z_]\w*)\s*=\s*" + _PS_LIT + r"\s*(?:;|$|\n)")


def js_unescape(value: str) -> str:
    def rep(m: re.Match) -> str:
        esc = m.group(1)
        if esc.startswith("x") and len(esc) == 3:
            return chr(int(esc[1:], 16))
        if esc.startswith("u{"):
            return _chr(int(esc[2:-1], 16)) or esc
        if esc.startswith("u") and len(esc) == 5:
            return chr(int(esc[1:], 16))
        return _JS_SIMPLE_ESC.get(esc, esc)
    return _JS_ESC_RE.sub(rep, value)


def ps_unescape(single: Optional[str], double: Optional[str]) -> str:
    if single is not None:
        return single.replace("''", "'")
    value = (double or "").replace('""', '"')
    return _PS_ESC_RE.sub(lambda m: _PS_SIMPLE_ESC.get(m.group(1), m.group(1)), value)


def _looks_like_code(value: str) -> bool:
    return len(value.strip()) >= 8 and any(c in value for c in "(=;$.\n ")


def find_eval_strings(text: str, style: str, limit: int = 20) -> list[str]:
    """Literal code handed to eval()/Execute/Invoke-Expression (directly or via a variable)."""
    found: list[str] = []

    def add(value: str) -> None:
        if len(found) < limit and _looks_like_code(value) and value not in found:
            found.append(value)

    if style == "js":
        assigned = {m.group(1): js_unescape(m.group(2) if m.group(2) is not None else m.group(3) or "")
                    for m in _JS_ASSIGN_RE.finditer(text)} if "eval" in text or "Function" in text or \
            "setTimeout" in text or "setInterval" in text else {}
        for m in _JS_EVAL_LIT_RE.finditer(text):
            add(js_unescape(m.group(1) if m.group(1) is not None else m.group(2) or ""))
        for m in _JS_EVAL_VAR_RE.finditer(text):
            if m.group(1) in assigned:
                add(assigned[m.group(1)])
    elif style == "vbs":
        low = text.lower()
        if "execute" in low or "eval" in low:
            assigned = {m.group(1).lower(): m.group(2).replace('""', '"') for m in _VBS_ASSIGN_RE.finditer(text)}
            for m in _VBS_EXEC_LIT_RE.finditer(text):
                add(m.group(1).replace('""', '"'))
            for m in _VBS_EXEC_VAR_RE.finditer(text):
                if m.group(1).lower() in assigned:
                    add(assigned[m.group(1).lower()])
    elif style == "ps":
        low = text.lower()
        if "iex" in low or "invoke-expression" in low or "scriptblock" in low or "invokescript" in low:
            assigned = {m.group(1).lower(): ps_unescape(m.group(2), m.group(3)) for m in _PS_ASSIGN_RE.finditer(text)}
            for rx in (_PS_IEX_LIT_RE, _PS_LIT_PIPE_RE):
                for m in rx.finditer(text):
                    add(ps_unescape(m.group(1), m.group(2)))
            for rx in (_PS_IEX_VAR_RE, _PS_VAR_PIPE_RE):
                for m in rx.finditer(text):
                    if m.group(1).lower() in assigned:
                        add(assigned[m.group(1).lower()])
    return found


def find_payloads(text: str, style: str, limit: int = 20) -> list[tuple[str, str]]:
    out: list[tuple[str, str]] = []
    seen: set[str] = set()
    compressed = bool(_COMPRESS_HINT_RE.search(text))

    def add(method: str, blob: str, utf16: bool = False) -> None:
        if len(out) >= limit or blob in seen:
            return
        seen.add(blob)
        raw = b64decode(blob)
        if not raw or len(raw) < 4:
            return
        if utf16:
            decoded = raw.decode("utf-16-le", "replace")
            if printable_ratio(decoded) >= 0.85:
                out.append((method, decoded))
                return
        decoded, suffix = _payload_text(raw, compressed)
        if decoded:
            out.append((method + suffix, decoded))

    for m in _ENC_CMD_RE.finditer(text):
        add("base64_encodedcommand", m.group(1), utf16=True)
    for m in _FROM_B64_RE.finditer(text):
        add("base64", m.group(1))
    for m in _ATOB_RE.finditer(text):
        add("base64", m.group(1))
    if style == "py":
        for m in _PY_B64_RE.finditer(text):
            add("base64", m.group(1))
    for value in find_eval_strings(text, style, limit):
        if len(out) >= limit:
            break
        if value not in seen:
            seen.add(value)
            out.append(("eval_string", value))
    for m in _QUOTED_B64_RE.finditer(text):
        blob = m.group(1)
        if len(set(blob)) >= 12 and not re.fullmatch(r"[A-Fa-f0-9]+", blob):
            add("base64", blob)
    for m in _QUOTED_HEX_RE.finditer(text):
        if len(out) >= limit or m.group(1) in seen:
            continue
        seen.add(m.group(1))
        try:
            raw = bytes.fromhex(m.group(1))
        except ValueError:
            continue
        decoded, suffix = _payload_text(raw, compressed)
        if decoded:
            out.append(("hex" + suffix, decoded))
    return out
