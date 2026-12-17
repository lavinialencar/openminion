import hashlib
import html
import json
import re
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from email.utils import parsedate_to_datetime
from typing import Any

from ..interfaces import (
    FetchProviderProtocol,
    FetchRequest,
    ProviderCapabilities,
    ProviderResult,
)
from ..policy import (
    FetchPolicyError as _FetchPolicyError,
    enforce_url_policy as _shared_enforce_url_policy,
    join_redirect_url as _shared_join_redirect_url,
    resolve_allow_private_hosts as _resolve_allow_private_hosts,
)

_REDIRECT_CODES = {301, 302, 303, 307, 308}
_CHARSET_RE = re.compile(r"charset=([A-Za-z0-9._-]+)", flags=re.IGNORECASE)
_HTML_PRESCAN_BYTES = 1024
_HTML_BOMS = (
    (b"\xef\xbb\xbf", "utf-8"),
    (b"\xff\xfe", "utf-16-le"),
    (b"\xfe\xff", "utf-16-be"),
)
_HTML_WHITESPACE = b"\t\n\x0c\r "
_X_USER_DEFINED = "x-user-defined"


# Admission table for HTML decoding: WHATWG Encoding Standard labels mapped to
# the standard-library codec that implements them. A label that is not here is
# unsupported; it is never passed to codecs.lookup. gb18030, big5hkscs, cp932
# and cp949 are close supersets of the WHATWG gbk/big5/shift_jis/euc-kr
# decoders, not byte-for-byte equivalents; iso-8859-8-i decodes as iso-8859-8;
# bytes the cp125x codecs leave undefined become U+FFFD, not C1 controls.
# One line per Python codec: "codec: label label ...".
_HTML_ENCODING_TABLE = """
utf-8: unicode-1-1-utf-8 unicode11utf8 unicode20utf8 utf-8 utf8 x-unicode20utf8
cp866: 866 cp866 csibm866 ibm866
iso8859_2: csisolatin2 iso-8859-2 iso-ir-101 iso8859-2 iso88592 iso_8859-2
    iso_8859-2:1987 l2 latin2
iso8859_3: csisolatin3 iso-8859-3 iso-ir-109 iso8859-3 iso88593 iso_8859-3
    iso_8859-3:1988 l3 latin3
iso8859_4: csisolatin4 iso-8859-4 iso-ir-110 iso8859-4 iso88594 iso_8859-4
    iso_8859-4:1988 l4 latin4
iso8859_5: csisolatincyrillic cyrillic iso-8859-5 iso-ir-144 iso8859-5 iso88595
    iso_8859-5 iso_8859-5:1988
iso8859_6: arabic asmo-708 csiso88596e csiso88596i csisolatinarabic ecma-114
    iso-8859-6 iso-8859-6-e iso-8859-6-i iso-ir-127 iso8859-6 iso88596 iso_8859-6
    iso_8859-6:1987
iso8859_7: csisolatingreek ecma-118 elot_928 greek greek8 iso-8859-7 iso-ir-126
    iso8859-7 iso88597 iso_8859-7 iso_8859-7:1987 sun_eu_greek
iso8859_8: csiso88598e csisolatinhebrew hebrew iso-8859-8 iso-8859-8-e iso-ir-138
    iso8859-8 iso88598 iso_8859-8 iso_8859-8:1988 visual csiso88598i iso-8859-8-i
    logical
iso8859_10: csisolatin6 iso-8859-10 iso-ir-157 iso8859-10 iso885910 l6 latin6
iso8859_13: iso-8859-13 iso8859-13 iso885913
iso8859_14: iso-8859-14 iso8859-14 iso885914
iso8859_15: csisolatin9 iso-8859-15 iso8859-15 iso885915 iso_8859-15 l9
iso8859_16: iso-8859-16
koi8_r: cskoi8r koi koi8 koi8-r koi8_r
koi8_u: koi8-ru koi8-u
mac_roman: csmacintosh mac macintosh x-mac-roman
cp874: dos-874 iso-8859-11 iso8859-11 iso885911 tis-620 windows-874
cp1250: cp1250 windows-1250 x-cp1250
cp1251: cp1251 windows-1251 x-cp1251
cp1252: ansi_x3.4-1968 ascii cp1252 cp819 csisolatin1 ibm819 iso-8859-1 iso-ir-100
    iso8859-1 iso88591 iso_8859-1 iso_8859-1:1987 l1 latin1 us-ascii windows-1252
    x-cp1252
cp1253: cp1253 windows-1253 x-cp1253
cp1254: cp1254 csisolatin5 iso-8859-9 iso-ir-148 iso8859-9 iso88599 iso_8859-9
    iso_8859-9:1989 l5 latin5 windows-1254 x-cp1254
cp1255: cp1255 windows-1255 x-cp1255
cp1256: cp1256 windows-1256 x-cp1256
cp1257: cp1257 windows-1257 x-cp1257
cp1258: cp1258 windows-1258 x-cp1258
mac_cyrillic: x-mac-cyrillic x-mac-ukrainian
gb18030: chinese csgb2312 csiso58gb231280 gb2312 gb_2312 gb_2312-80 gbk iso-ir-58
    x-gbk gb18030
big5hkscs: big5 big5-hkscs cn-big5 csbig5 x-x-big5
euc_jp: cseucpkdfmtjapanese euc-jp x-euc-jp
iso2022_jp: csiso2022jp iso-2022-jp
cp932: csshiftjis ms932 ms_kanji shift-jis shift_jis sjis windows-31j x-sjis
cp949: cseuckr csksc56011987 euc-kr iso-ir-149 korean ks_c_5601-1987 ks_c_5601-1989
    ksc5601 ksc_5601 windows-949
utf-16-be: unicodefffe utf-16be
utf-16-le: csunicode iso-10646-ucs-2 ucs-2 unicode unicodefeff utf-16 utf-16le
"""
_HTML_ENCODING_LABELS: dict[str, str] = {}
for _codec, _labels in re.findall(r"^(\S+):((?:.|\n )*)", _HTML_ENCODING_TABLE, re.M):
    _HTML_ENCODING_LABELS.update(dict.fromkeys(_labels.split(), _codec))
_HTML_ENCODING_LABELS[_X_USER_DEFINED] = _X_USER_DEFINED
del _codec, _labels


_SCRIPT_STYLE_RE = re.compile(
    r"<(script|style)\b[^>]*>.*?</\1>", flags=re.IGNORECASE | re.DOTALL
)
_TAG_RE = re.compile(r"<[^>]+>")
_TITLE_RE = re.compile(r"<title\b[^>]*>(.*?)</title>", flags=re.IGNORECASE | re.DOTALL)
_XML_CONTENT_TYPES = (
    "application/atom+xml",
    "application/rss+xml",
    "application/xml",
    "text/xml",
)


@dataclass
class _FetchStep:
    status_code: int
    final_url: str
    headers: dict[str, str]
    body: bytes


class _FetchProviderError(Exception):
    def __init__(
        self, code: str, message: str, details: dict[str, Any] | None = None
    ) -> None:
        super().__init__(message)
        self.code = str(code)
        self.message = str(message)
        self.details = dict(details or {})


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args: Any, **kwargs: Any) -> None:
        return None


def _bounded_int(value: Any, default: int, *, lower: int, upper: int) -> int:
    try:
        parsed = int(value)
    except (TypeError, ValueError):
        parsed = default
    return max(lower, min(upper, parsed))


def _fail(code: str, message: str, details: dict[str, Any] | None = None) -> None:
    raise _FetchProviderError(code=code, message=message, details=details)


def _enforce_url_policy(
    url: str, *, allow_private_hosts: bool
) -> urllib.parse.ParseResult:
    try:
        return _shared_enforce_url_policy(url, allow_private_hosts=allow_private_hosts)
    except _FetchPolicyError as exc:
        raise _FetchProviderError(
            code=exc.code, message=exc.message, details=dict(exc.details)
        ) from exc


def _join_redirect_url(base_url: str, location: str) -> str:
    try:
        return _shared_join_redirect_url(base_url, location)
    except _FetchPolicyError as exc:
        raise _FetchProviderError(
            code=exc.code, message=exc.message, details=dict(exc.details)
        ) from exc


def _decode_body(content_type: str, payload: bytes) -> str:
    charset_match = _CHARSET_RE.search(str(content_type or ""))
    charset = charset_match.group(1).strip() if charset_match else "utf-8"
    try:
        return payload.decode(charset, errors="replace")
    except LookupError:
        return payload.decode("utf-8", errors="replace")


def _html_encoding_for_label(label: str | bytes) -> str | None:
    """WHATWG "get an encoding", limited to _HTML_ENCODING_LABELS."""
    if isinstance(label, bytes):
        label = label.decode("latin-1")
    return _HTML_ENCODING_LABELS.get(label.strip("\t\n\x0c\r ").lower())


class _PrescanTruncated(Exception):
    """The prescan window ended inside a tag, attribute or comment."""


def _prescan_get_attribute(data: bytes, pos: int) -> tuple[bytes, bytes, int] | None:
    """HTML "get an attribute": returns (name, value, new_pos) or None at '>'."""
    end = len(data)

    def at(i: int) -> int:
        if i >= end:
            raise _PrescanTruncated
        return data[i]

    while at(pos) in _HTML_WHITESPACE or at(pos) == 0x2F:
        pos += 1
    if at(pos) == 0x3E:
        return None
    name = bytearray()
    value = bytearray()
    while True:
        byte = at(pos)
        if byte == 0x3D and name:
            pos += 1
            break
        if byte in _HTML_WHITESPACE:
            while at(pos) in _HTML_WHITESPACE:
                pos += 1
            if at(pos) != 0x3D:
                return bytes(name), b"", pos
            pos += 1
            break
        if byte in (0x2F, 0x3E):
            return bytes(name), b"", pos
        name.append(byte + 0x20 if 0x41 <= byte <= 0x5A else byte)
        pos += 1
    while at(pos) in _HTML_WHITESPACE:
        pos += 1
    byte = at(pos)
    if byte in (0x22, 0x27):
        quote = byte
        while True:
            pos += 1
            byte = at(pos)
            if byte == quote:
                return bytes(name), bytes(value), pos + 1
            value.append(byte + 0x20 if 0x41 <= byte <= 0x5A else byte)
    if byte == 0x3E:
        return bytes(name), b"", pos
    while True:
        value.append(byte + 0x20 if 0x41 <= byte <= 0x5A else byte)
        pos += 1
        byte = at(pos)
        if byte in _HTML_WHITESPACE or byte == 0x3E:
            return bytes(name), bytes(value), pos


def _encoding_from_meta_content(content: bytes) -> str | None:
    """HTML "extract a character encoding from a meta element"."""
    lowered = content.lower()
    pos = 0
    while True:
        found = lowered.find(b"charset", pos)
        if found < 0:
            return None
        pos = found + len(b"charset")
        while pos < len(content) and content[pos] in _HTML_WHITESPACE:
            pos += 1
        if pos >= len(content) or content[pos] != 0x3D:
            continue
        pos += 1
        while pos < len(content) and content[pos] in _HTML_WHITESPACE:
            pos += 1
        if pos >= len(content):
            return None
        byte = content[pos]
        if byte in (0x22, 0x27):
            closing = content.find(bytes([byte]), pos + 1)
            if closing < 0:
                return None
            return _html_encoding_for_label(content[pos + 1 : closing])
        stop = pos
        while stop < len(content) and content[stop] not in _HTML_WHITESPACE + b";":
            stop += 1
        return _html_encoding_for_label(content[pos:stop])


def _prescan_meta(data: bytes, pos: int) -> tuple[str | None, int]:
    """Read one <meta>'s attributes; returns (encoding or None, new_pos)."""
    seen: set[bytes] = set()
    got_pragma = False
    need_pragma: bool | None = None
    charset: str | None = None
    charset_failed = False
    while True:
        attribute = _prescan_get_attribute(data, pos)
        if attribute is None:
            break
        name, value, pos = attribute
        if name in seen:
            continue
        seen.add(name)
        if name == b"http-equiv":
            if value == b"content-type":
                got_pragma = True
        elif name == b"content":
            if charset is None and not charset_failed:
                extracted = _encoding_from_meta_content(value)
                if extracted is not None:
                    charset = extracted
                    need_pragma = True
        elif name == b"charset":
            if charset is None and not charset_failed:
                charset = _html_encoding_for_label(value)
                charset_failed = charset is None
                need_pragma = False
    if need_pragma is None or charset is None:
        return None, pos
    if need_pragma and not got_pragma:
        return None, pos
    if charset in ("utf-16-le", "utf-16-be"):
        return "utf-8", pos
    if charset == _X_USER_DEFINED:
        return "cp1252", pos
    return charset, pos


def _prescan_html_encoding(data: bytes) -> str | None:
    """Bounded HTML prescan over the first _HTML_PRESCAN_BYTES bytes.

    Follows the WHATWG "prescan a byte stream to determine its encoding" steps
    that decide the encoding: comments are skipped, attributes of every tag are
    consumed (so a quoted "<meta" inside another tag selects nothing), the
    first duplicate attribute wins, and anything cut by the window boundary
    selects nothing. Not implemented: XML declaration sniffing, tentative vs.
    certain confidence, reparsing on a later change, and content sniffing. This
    is not a browser-conformance claim.
    """
    data = data[:_HTML_PRESCAN_BYTES]
    lowered = data.lower()
    pos = 0
    try:
        while pos < len(data):
            if data[pos] != 0x3C:
                pos += 1
                continue
            if data.startswith(b"<!--", pos):
                closing = data.find(b"-->", pos + 2)
                if closing < 0:
                    return None
                pos = closing + 3
                continue
            if (
                lowered.startswith(b"<meta", pos)
                and pos + 5 < len(data)
                and (data[pos + 5] in _HTML_WHITESPACE or data[pos + 5] == 0x2F)
            ):
                encoding, pos = _prescan_meta(data, pos + 6)
                if encoding is not None:
                    return encoding
                pos += 1
                continue
            tag_start = pos + 2 if data.startswith(b"</", pos) else pos + 1
            if tag_start < len(data) and (
                0x41 <= data[tag_start] <= 0x5A or 0x61 <= data[tag_start] <= 0x7A
            ):
                pos = tag_start
                while data[pos] not in _HTML_WHITESPACE and data[pos] != 0x3E:
                    pos += 1
                    if pos >= len(data):
                        return None
                while (attribute := _prescan_get_attribute(data, pos)) is not None:
                    pos = attribute[2]
                pos += 1
                continue
            if data.startswith((b"<!", b"</", b"<?"), pos):
                closing = data.find(b">", pos + 2)
                if closing < 0:
                    return None
                pos = closing + 1
                continue
            pos += 1
    except _PrescanTruncated:
        return None
    return None


def _decode_html_body(content_type: str, payload: bytes) -> str:
    """Decode HTML: BOM, then a supported header label, then the meta prescan.

    Labels outside _HTML_ENCODING_LABELS are unsupported and fall through to
    the next source. When neither the header nor the prescan yields a
    supported label, the result is exactly today's _decode_body output.
    """
    for bom, encoding in _HTML_BOMS:
        if payload.startswith(bom):
            return payload[len(bom) :].decode(encoding, errors="replace")
    header_match = _CHARSET_RE.search(str(content_type or ""))
    if header_match:
        encoding = _html_encoding_for_label(header_match.group(1))
        if encoding is not None and encoding != _X_USER_DEFINED:
            return payload.decode(encoding, errors="replace")
    encoding = _prescan_html_encoding(payload)
    if encoding is not None:
        return payload.decode(encoding, errors="replace")
    return _decode_body(content_type, payload)


def _extract_html_title(text: str) -> str:
    match = _TITLE_RE.search(text)
    if not match:
        return ""
    return re.sub(r"\s+", " ", html.unescape(match.group(1) or "")).strip()


def _extract_html_text(text: str) -> str:
    without_script = _SCRIPT_STYLE_RE.sub(" ", text)
    without_tags = _TAG_RE.sub(" ", without_script)
    unescaped = html.unescape(without_tags)
    return re.sub(r"\s+", " ", unescaped).strip()


def _open_once(
    *,
    url: str,
    method: str,
    headers: dict[str, str],
    timeout_ms: int,
    max_bytes: int,
    read_body: bool,
) -> _FetchStep:
    opener = urllib.request.build_opener(_NoRedirect)
    request = urllib.request.Request(url=url, method=method, headers=headers)
    response: Any
    try:
        response = opener.open(request, timeout=max(timeout_ms, 1) / 1000.0)
    except urllib.error.HTTPError as exc:
        response = exc
    except urllib.error.URLError as exc:
        reason = getattr(exc, "reason", "")
        if isinstance(reason, TimeoutError):
            _fail("TIMEOUT", "Fetch timed out", {"url": url})
        if isinstance(reason, OSError) and "timed out" in str(reason).lower():
            _fail("TIMEOUT", "Fetch timed out", {"url": url})
        _fail(
            "UPSTREAM_ERROR",
            "Network request failed",
            {"url": url, "reason": str(reason or exc)},
        )

    status_code = int(
        getattr(response, "status", 0) or getattr(response, "code", 0) or 0
    )
    final_url = str(response.geturl() or url)
    header_items = {}
    try:
        header_items = {
            str(key).lower(): str(value) for key, value in response.headers.items()
        }
    except Exception:
        header_items = {}

    body = b""
    if read_body and status_code not in _REDIRECT_CODES:
        body = response.read(max_bytes + 1)
        if len(body) > max_bytes:
            _fail(
                "MAX_BYTES_EXCEEDED",
                "Response exceeded max_bytes",
                {"max_bytes": max_bytes, "url": final_url},
            )
    try:
        response.close()
    except Exception:
        pass
    return _FetchStep(
        status_code=status_code, final_url=final_url, headers=header_items, body=body
    )


def _rate_limit_details(headers: dict[str, str]) -> dict[str, str]:
    retry_after = str(headers.get("retry-after", "") or "").strip()[:128]
    reset = str(headers.get("x-ratelimit-reset", "") or "").strip()[:128]
    details = {
        key: value
        for key, value in {"retry_after": retry_after, "reset": reset}.items()
        if value
    }
    now = datetime.now(timezone.utc)
    eligible: datetime | None = None
    if retry_after.isdigit():
        try:
            eligible = now + timedelta(seconds=int(retry_after))
        except (OverflowError, ValueError):
            eligible = None
    elif retry_after:
        try:
            eligible = parsedate_to_datetime(retry_after)
        except (OverflowError, TypeError, ValueError):
            eligible = None
    if eligible is None and reset.isdigit():
        try:
            eligible = datetime.fromtimestamp(int(reset), tz=timezone.utc)
        except (OverflowError, OSError, ValueError):
            eligible = None
    if eligible is not None:
        if eligible.tzinfo is None:
            eligible = eligible.replace(tzinfo=timezone.utc)
        details["next_eligible_at"] = eligible.isoformat().replace("+00:00", "Z")
    return details


def _raise_for_status(response: _FetchStep) -> None:
    if response.status_code < 400:
        return
    details: dict[str, Any] = {
        "status_code": response.status_code,
        "url": response.final_url,
    }
    if response.status_code == 429:
        details.update(_rate_limit_details(response.headers))
    _fail(
        "RATE_LIMITED" if response.status_code == 429 else "UPSTREAM_ERROR",
        f"Upstream returned HTTP {response.status_code}",
        details,
    )


class CoreHttpFetchProvider(FetchProviderProtocol):
    name = "core-http"
    capabilities: ProviderCapabilities = {
        "render": ["none"],
        "extract": ["none", "text", "auto"],
        "formats": [
            "text/html",
            "text/plain",
            "application/json",
            *_XML_CONTENT_TYPES,
        ],
    }

    def fetch(self, request: FetchRequest, ctx: Any | None = None) -> ProviderResult:
        started = time.time()
        try:
            requested_url = str(request.get("url", "")).strip()
            method = str(request.get("method", "GET") or "GET").strip().upper()
            if method not in {"GET", "HEAD"}:
                _fail(
                    "INVALID_ARGUMENT", "Unsupported fetch method", {"method": method}
                )

            timeout_ms = _bounded_int(
                request.get("timeout_ms"), 8000, lower=100, upper=30000
            )
            max_bytes = _bounded_int(
                request.get("max_bytes"), 2_000_000, lower=1_024, upper=10_000_000
            )
            max_redirects = _bounded_int(
                request.get("max_redirects"), 5, lower=0, upper=10
            )
            follow_redirects = bool(request.get("follow_redirects", True))

            headers: dict[str, str] = {}
            if isinstance(request.get("headers"), dict):
                headers = {
                    str(key): str(value)
                    for key, value in request["headers"].items()
                    if str(key).strip()
                }
            accept = str(request.get("accept", "")).strip()
            if accept and "accept" not in {key.lower() for key in headers}:
                headers["Accept"] = accept
            if "User-Agent" not in headers and "user-agent" not in {
                key.lower() for key in headers
            }:
                headers["User-Agent"] = "OpenMinionFetch/1.0"

            allow_private_hosts = _resolve_allow_private_hosts(dict(request), ctx)

            _enforce_url_policy(requested_url, allow_private_hosts=allow_private_hosts)

            current_url = requested_url
            redirect_hops = 0
            response_step: _FetchStep | None = None
            warnings: list[str] = []

            while True:
                _enforce_url_policy(
                    current_url, allow_private_hosts=allow_private_hosts
                )
                response_step = _open_once(
                    url=current_url,
                    method=method,
                    headers=headers,
                    timeout_ms=timeout_ms,
                    max_bytes=max_bytes,
                    read_body=method != "HEAD",
                )
                if response_step.status_code in _REDIRECT_CODES and follow_redirects:
                    location = response_step.headers.get("location", "").strip()
                    if not location:
                        break
                    if redirect_hops >= max_redirects:
                        _fail(
                            "REDIRECT_LIMIT_EXCEEDED",
                            "Redirect limit exceeded",
                            {"max_redirects": max_redirects, "url": current_url},
                        )
                    next_url = _join_redirect_url(current_url, location)
                    _enforce_url_policy(
                        next_url, allow_private_hosts=allow_private_hosts
                    )
                    current_url = next_url
                    redirect_hops += 1
                    continue
                break

            if response_step is None:
                _fail(
                    "UPSTREAM_ERROR",
                    "No response received from upstream",
                    {"url": requested_url},
                )

            _raise_for_status(response_step)

            content_type = str(response_step.headers.get("content-type", "")).strip()
            extracted_text = ""
            title = ""
            language = ""
            if method != "HEAD":
                lowered_ct = content_type.lower()
                if "text/html" in lowered_ct:
                    decoded = _decode_html_body(content_type, response_step.body)
                else:
                    decoded = _decode_body(content_type, response_step.body)
                if "application/json" in lowered_ct:
                    try:
                        parsed = json.loads(decoded)
                        extracted_text = json.dumps(
                            parsed, ensure_ascii=False, indent=2
                        )
                    except json.JSONDecodeError:
                        extracted_text = decoded
                elif "text/html" in lowered_ct:
                    title = _extract_html_title(decoded)
                    extracted_text = _extract_html_text(decoded)
                    html_lang = re.search(
                        r"<html\b[^>]*\blang=['\"]?([^'\"> ]+)",
                        decoded,
                        flags=re.IGNORECASE,
                    )
                    if html_lang:
                        language = str(html_lang.group(1) or "").strip()
                elif any(token in lowered_ct for token in _XML_CONTENT_TYPES):
                    extracted_text = decoded
                elif lowered_ct.startswith("text/") or not lowered_ct:
                    extracted_text = decoded
                else:
                    warnings.append("UNSUPPORTED_CONTENT_TYPE")

            duration_ms = int((time.time() - started) * 1000)
            return {
                "ok": True,
                "final_url": response_step.final_url,
                "status_code": response_step.status_code,
                "headers": dict(response_step.headers),
                "content_type": content_type,
                "content_bytes": len(response_step.body),
                "raw_body": response_step.body,
                "extracted_text": extracted_text,
                "title": title,
                "language": language,
                "warnings": warnings,
                "meta": {
                    "duration_ms": duration_ms,
                    "redirect_hops": redirect_hops,
                    "hash": f"sha256:{hashlib.sha256(response_step.body).hexdigest()}",
                },
            }
        except _FetchProviderError as exc:
            return {
                "ok": False,
                "error": {
                    "code": exc.code,
                    "message": exc.message,
                    "details": dict(exc.details),
                },
                "warnings": [],
            }


provider = CoreHttpFetchProvider()


__all__ = ["CoreHttpFetchProvider", "provider"]
