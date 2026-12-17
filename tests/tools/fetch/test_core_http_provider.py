from __future__ import annotations

import urllib.error

import openminion.tools.fetch.providers.core_http as core_http_module
from openminion.tools.fetch.providers.core_http import CoreHttpFetchProvider, _FetchStep


def test_provider_blocks_non_http_scheme() -> None:
    provider = CoreHttpFetchProvider()
    payload = provider.fetch({"url": "file:///etc/passwd"})
    assert payload["ok"] is False
    assert payload["error"]["code"] == "SCHEME_NOT_ALLOWED"


def test_provider_blocks_loopback_url() -> None:
    provider = CoreHttpFetchProvider()
    payload = provider.fetch({"url": "http://127.0.0.1:8080"})
    assert payload["ok"] is False
    assert payload["error"]["code"] == "SSRF_BLOCKED"


def test_provider_enforces_redirect_limit(monkeypatch) -> None:
    provider = CoreHttpFetchProvider()

    monkeypatch.setattr(
        "openminion.tools.fetch.providers.core_http._enforce_url_policy",
        lambda url, allow_private_hosts=False: object(),
    )
    monkeypatch.setattr(
        "openminion.tools.fetch.providers.core_http._open_once",
        lambda **kwargs: _FetchStep(
            status_code=302,
            final_url=str(kwargs["url"]),
            headers={"location": "https://example.com/next"},
            body=b"",
        ),
    )

    payload = provider.fetch(
        {
            "url": "https://example.com/start",
            "follow_redirects": True,
            "max_redirects": 0,
            "method": "GET",
        }
    )
    assert payload["ok"] is False
    assert payload["error"]["code"] == "REDIRECT_LIMIT_EXCEEDED"


def test_provider_extracts_html_text_and_title(monkeypatch) -> None:
    provider = CoreHttpFetchProvider()

    monkeypatch.setattr(
        "openminion.tools.fetch.providers.core_http._enforce_url_policy",
        lambda url, allow_private_hosts=False: object(),
    )
    monkeypatch.setattr(
        "openminion.tools.fetch.providers.core_http._open_once",
        lambda **kwargs: _FetchStep(
            status_code=200,
            final_url=str(kwargs["url"]),
            headers={"content-type": "text/html; charset=utf-8"},
            body=b"<html lang='en'><head><title>Example Domain</title></head><body><h1>Hello</h1></body></html>",
        ),
    )

    payload = provider.fetch({"url": "https://example.com", "method": "GET"})
    assert payload["ok"] is True
    assert payload["status_code"] == 200
    assert payload["title"] == "Example Domain"
    assert "Hello" in payload["extracted_text"]


def test_provider_returns_bounded_xml_as_text(monkeypatch) -> None:
    provider = CoreHttpFetchProvider()
    monkeypatch.setattr(
        "openminion.tools.fetch.providers.core_http._enforce_url_policy",
        lambda url, allow_private_hosts=False: object(),
    )
    monkeypatch.setattr(
        "openminion.tools.fetch.providers.core_http._open_once",
        lambda **kwargs: _FetchStep(
            status_code=200,
            final_url=str(kwargs["url"]),
            headers={"content-type": "application/atom+xml", "etag": '"v1"'},
            body=b"<feed><entry><id>1</id></entry></feed>",
        ),
    )

    payload = provider.fetch({"url": "https://example.com/feed", "method": "GET"})
    assert payload["ok"] is True
    assert payload["extracted_text"].startswith("<feed>")
    assert "UNSUPPORTED_CONTENT_TYPE" not in payload["warnings"]


def test_provider_exposes_only_safe_rate_limit_facts(monkeypatch) -> None:
    provider = CoreHttpFetchProvider()
    monkeypatch.setattr(
        "openminion.tools.fetch.providers.core_http._enforce_url_policy",
        lambda url, allow_private_hosts=False: object(),
    )
    monkeypatch.setattr(
        "openminion.tools.fetch.providers.core_http._open_once",
        lambda **kwargs: _FetchStep(
            status_code=429,
            final_url=str(kwargs["url"]),
            headers={
                "content-type": "text/plain",
                "retry-after": "120",
                "authorization": "secret",
            },
            body=b"",
        ),
    )

    payload = provider.fetch({"url": "https://example.com/feed", "method": "GET"})
    assert payload["ok"] is False
    assert payload["error"]["code"] == "RATE_LIMITED"
    details = payload["error"]["details"]
    assert details["retry_after"] == "120"
    assert "next_eligible_at" in details
    assert "authorization" not in details


def test_provider_normalizes_impractically_large_rate_limit_values(monkeypatch) -> None:
    provider = CoreHttpFetchProvider()
    monkeypatch.setattr(
        "openminion.tools.fetch.providers.core_http._enforce_url_policy",
        lambda url, allow_private_hosts=False: object(),
    )
    monkeypatch.setattr(
        "openminion.tools.fetch.providers.core_http._open_once",
        lambda **kwargs: _FetchStep(
            status_code=429,
            final_url=str(kwargs["url"]),
            headers={"retry-after": "9" * 5_000},
            body=b"",
        ),
    )

    payload = provider.fetch({"url": "https://example.com/feed", "method": "GET"})

    assert payload["error"]["code"] == "RATE_LIMITED"
    assert len(payload["error"]["details"]["retry_after"]) == 128
    assert "next_eligible_at" not in payload["error"]["details"]


def test_provider_normalizes_overflowing_rate_limit_date(monkeypatch) -> None:
    provider = CoreHttpFetchProvider()
    monkeypatch.setattr(
        "openminion.tools.fetch.providers.core_http._enforce_url_policy",
        lambda url, allow_private_hosts=False: object(),
    )
    monkeypatch.setattr(
        "openminion.tools.fetch.providers.core_http._open_once",
        lambda **kwargs: _FetchStep(
            status_code=429,
            final_url=str(kwargs["url"]),
            headers={"retry-after": "Mon, 01 Jan 999999999999999999999 00:00:00 GMT"},
            body=b"",
        ),
    )

    payload = provider.fetch({"url": "https://example.com/feed", "method": "GET"})

    assert payload["error"]["code"] == "RATE_LIMITED"
    assert "next_eligible_at" not in payload["error"]["details"]


def test_provider_head_skips_body(monkeypatch) -> None:
    provider = CoreHttpFetchProvider()

    monkeypatch.setattr(
        "openminion.tools.fetch.providers.core_http._enforce_url_policy",
        lambda url, allow_private_hosts=False: object(),
    )
    monkeypatch.setattr(
        "openminion.tools.fetch.providers.core_http._open_once",
        lambda **kwargs: _FetchStep(
            status_code=200,
            final_url=str(kwargs["url"]),
            headers={"content-type": "text/plain", "content-length": "42"},
            body=b"",
        ),
    )

    payload = provider.fetch({"url": "https://example.com", "method": "HEAD"})
    assert payload["ok"] is True
    assert payload["status_code"] == 200
    assert payload["content_bytes"] == 0


def test_open_once_maps_timeout_error() -> None:
    class _TimeoutOpener:
        def open(self, _request, timeout=None):  # type: ignore[no-untyped-def]
            del timeout
            raise urllib.error.URLError(TimeoutError("timed out"))

    original_build_opener = core_http_module.urllib.request.build_opener
    core_http_module.urllib.request.build_opener = lambda *_args, **_kwargs: (
        _TimeoutOpener()
    )  # type: ignore[assignment]
    try:
        try:
            core_http_module._open_once(
                url="https://example.com",
                method="GET",
                headers={},
                timeout_ms=1000,
                max_bytes=1024,
                read_body=True,
            )
            assert False, "expected timeout error"
        except Exception as exc:
            assert isinstance(exc, core_http_module._FetchProviderError)
            assert exc.code == "TIMEOUT"
    finally:
        core_http_module.urllib.request.build_opener = original_build_opener


def test_open_once_enforces_max_bytes() -> None:
    class _Response:
        status = 200
        headers = {"content-type": "text/plain"}

        def geturl(self) -> str:
            return "https://example.com"

        def read(self, _size: int) -> bytes:
            return b"x" * 7

        def close(self) -> None:
            return None

    class _Opener:
        def open(self, _request, timeout=None):  # type: ignore[no-untyped-def]
            del timeout
            return _Response()

    original_build_opener = core_http_module.urllib.request.build_opener
    core_http_module.urllib.request.build_opener = lambda *_args, **_kwargs: _Opener()  # type: ignore[assignment]
    try:
        try:
            core_http_module._open_once(
                url="https://example.com",
                method="GET",
                headers={},
                timeout_ms=1000,
                max_bytes=5,
                read_body=True,
            )
            assert False, "expected max-bytes error"
        except Exception as exc:
            assert isinstance(exc, core_http_module._FetchProviderError)
            assert exc.code == "MAX_BYTES_EXCEEDED"
    finally:
        core_http_module.urllib.request.build_opener = original_build_opener


_PT_TEXT = "Presidência da República. Art. 1º A locação de imóvel urbano"
_PT_LEGACY = _PT_TEXT.encode("windows-1252")


def _fetch_bytes(monkeypatch, content_type: str, body: bytes) -> dict:
    provider = CoreHttpFetchProvider()
    monkeypatch.setattr(
        "openminion.tools.fetch.providers.core_http._enforce_url_policy",
        lambda url, allow_private_hosts=False: object(),
    )
    monkeypatch.setattr(
        "openminion.tools.fetch.providers.core_http._open_once",
        lambda **kwargs: _FetchStep(
            status_code=200,
            final_url=str(kwargs["url"]),
            headers={"content-type": content_type},
            body=body,
        ),
    )
    return provider.fetch({"url": "https://example.com/lei.htm", "method": "GET"})


def _html(head: bytes, body: bytes) -> bytes:
    return (
        b"<html><head>"
        + head
        + b"<title>L</title></head><body>"
        + body
        + b"</body></html>"
    )


def test_html_meta_charset_decodes_legacy_bytes(monkeypatch) -> None:
    payload = _fetch_bytes(
        monkeypatch, "text/html", _html(b'<meta charset="windows-1252">', _PT_LEGACY)
    )
    assert _PT_TEXT in payload["extracted_text"]
    assert "�" not in payload["extracted_text"]


def test_html_http_equiv_charset_decodes_legacy_bytes(monkeypatch) -> None:
    head = b'<meta http-equiv="Content-Type" content="text/html; charset=iso-8859-1">'
    payload = _fetch_bytes(monkeypatch, "text/html", _html(head, _PT_LEGACY))
    assert _PT_TEXT in payload["extracted_text"]


def test_html_header_charset_wins_over_meta(monkeypatch) -> None:
    body = _html(b'<meta charset="utf-8">', _PT_LEGACY)
    payload = _fetch_bytes(monkeypatch, "text/html; charset=windows-1252", body)
    assert _PT_TEXT in payload["extracted_text"]


def test_html_bom_wins_over_header_charset(monkeypatch) -> None:
    body = b"\xef\xbb\xbf" + _html(b"", _PT_TEXT.encode("utf-8"))
    payload = _fetch_bytes(monkeypatch, "text/html; charset=windows-1252", body)
    assert _PT_TEXT in payload["extracted_text"]
    assert not payload["extracted_text"].startswith("﻿")


def test_html_unknown_header_label_falls_through_to_meta(monkeypatch) -> None:
    body = _html(b'<meta charset="windows-1252">', _PT_LEGACY)
    payload = _fetch_bytes(monkeypatch, "text/html; charset=no-such-label", body)
    assert _PT_TEXT in payload["extracted_text"]


def test_html_unknown_or_non_text_meta_label_keeps_utf8(monkeypatch) -> None:
    for label in (b"no-such-label", b"rot13", b"base64"):
        body = _html(b'<meta charset="' + label + b'">', _PT_TEXT.encode("utf-8"))
        payload = _fetch_bytes(monkeypatch, "text/html", body)
        assert _PT_TEXT in payload["extracted_text"]


def test_html_utf16_meta_label_is_read_as_utf8(monkeypatch) -> None:
    body = _html(b'<meta charset="utf-16">', _PT_TEXT.encode("utf-8"))
    payload = _fetch_bytes(monkeypatch, "text/html", body)
    assert _PT_TEXT in payload["extracted_text"]


def test_html_meta_after_prescan_window_is_ignored(monkeypatch) -> None:
    filler = b"<!--" + b"x" * 1100 + b"-->"
    body = _html(filler + b'<meta charset="windows-1252">', _PT_LEGACY)
    payload = _fetch_bytes(monkeypatch, "text/html", body)
    assert "�" in payload["extracted_text"]


def test_html_body_truncated_inside_meta_label_keeps_utf8(monkeypatch) -> None:
    body = _PT_TEXT.encode("utf-8") + b'<meta charset="windows-12'
    payload = _fetch_bytes(monkeypatch, "text/html", body)
    assert payload["ok"] is True
    assert _PT_TEXT in payload["extracted_text"]


def test_unlabeled_utf8_html_is_unchanged(monkeypatch) -> None:
    payload = _fetch_bytes(
        monkeypatch, "text/html", _html(b"", _PT_TEXT.encode("utf-8"))
    )
    assert _PT_TEXT in payload["extracted_text"]


def test_unlabeled_legacy_html_without_meta_keeps_utf8_replacement(monkeypatch) -> None:
    payload = _fetch_bytes(monkeypatch, "text/html", _html(b"", _PT_LEGACY))
    assert "�" in payload["extracted_text"]


def test_non_html_bodies_ignore_meta_charset(monkeypatch) -> None:
    legacy_with_meta = b'<meta charset="windows-1252">' + _PT_LEGACY
    for content_type in ("text/plain", "application/xml", ""):
        payload = _fetch_bytes(monkeypatch, content_type, legacy_with_meta)
        assert "�" in payload["extracted_text"], content_type


def test_html_decoding_keeps_raw_body_and_hash(monkeypatch) -> None:
    import hashlib

    body = _html(b'<meta charset="windows-1252">', _PT_LEGACY)
    payload = _fetch_bytes(monkeypatch, "text/html", body)
    assert payload["raw_body"] == body
    assert payload["meta"]["hash"] == f"sha256:{hashlib.sha256(body).hexdigest()}"


def _legacy_decode_body(content_type: str, payload: bytes) -> str:
    from openminion.tools.fetch.providers.core_http import _decode_body

    return _decode_body(content_type, payload)


def test_html_commented_out_meta_does_not_select(monkeypatch) -> None:
    head = b'<!-- <meta charset="windows-1252"> -->'
    payload = _fetch_bytes(
        monkeypatch, "text/html", _html(head, _PT_TEXT.encode("utf-8"))
    )
    assert _PT_TEXT in payload["extracted_text"]


def test_html_unclosed_comment_stops_prescan(monkeypatch) -> None:
    body = b'<html><!-- never closed <meta charset="windows-1252">' + _PT_LEGACY
    payload = _fetch_bytes(monkeypatch, "text/html", body)
    assert "�" in payload["extracted_text"]


def test_html_meta_inside_quoted_attribute_does_not_select(monkeypatch) -> None:
    head = b"<link title='<meta charset=windows-1252>' rel=x>"
    payload = _fetch_bytes(
        monkeypatch, "text/html", _html(head, _PT_TEXT.encode("utf-8"))
    )
    assert _PT_TEXT in payload["extracted_text"]


def test_html_duplicate_charset_attribute_first_wins(monkeypatch) -> None:
    head = b'<meta charset="windows-1252" charset="utf-8">'
    payload = _fetch_bytes(monkeypatch, "text/html", _html(head, _PT_LEGACY))
    assert _PT_TEXT in payload["extracted_text"]


def test_html_meta_cut_at_prescan_boundary_does_not_select(monkeypatch) -> None:
    meta = b'<meta charset="windows-1252">'
    filler = b"<p>" + b"x" * (1024 - 3 - 10)
    body = filler + meta + _PT_LEGACY
    assert len(filler) < 1024 < len(filler) + len(meta)
    payload = _fetch_bytes(monkeypatch, "text/html", body)
    assert "�" in payload["extracted_text"]


def test_html_unsupported_labels_fall_through_to_decode_body(monkeypatch) -> None:
    from openminion.tools.fetch.providers.core_http import _decode_html_body

    utf8_body = _html(b"", _PT_TEXT.encode("utf-8"))
    for label in ("utf-7", "rot_13", "base64_codec", "utf-16-foo", "replacement"):
        content_type = f"text/html; charset={label}"
        assert _decode_html_body(content_type, utf8_body) == _legacy_decode_body(
            content_type, utf8_body
        ), label
        _fetch_bytes(monkeypatch, content_type, utf8_body)
        meta_body = _html(
            b'<meta charset="' + label.encode() + b'">', _PT_TEXT.encode("utf-8")
        )
        assert _decode_html_body("text/html", meta_body) == _legacy_decode_body(
            "text/html", meta_body
        ), label
        payload = _fetch_bytes(monkeypatch, "text/html", meta_body)
        assert _PT_TEXT in payload["extracted_text"], label


def test_html_header_label_outside_table_keeps_todays_decoding(monkeypatch) -> None:
    body = _html(b"", _PT_TEXT.encode("cp850"))
    payload = _fetch_bytes(monkeypatch, "text/html; charset=cp850", body)
    assert _PT_TEXT in payload["extracted_text"]


def test_html_header_iso_8859_1_decodes_as_windows_1252(monkeypatch) -> None:
    body = _html(b"", "“Lei” – €".encode("windows-1252"))
    payload = _fetch_bytes(monkeypatch, "text/html; charset=iso-8859-1", body)
    assert "“Lei” – €" in payload["extracted_text"]


def test_html_utf16_meta_labels_read_as_utf8(monkeypatch) -> None:
    for label in (b"utf-16le", b"utf-16", b"UTF-16BE"):
        body = _html(b'<meta charset="' + label + b'">', _PT_TEXT.encode("utf-8"))
        payload = _fetch_bytes(monkeypatch, "text/html", body)
        assert _PT_TEXT in payload["extracted_text"], label


def test_html_unsupported_header_then_valid_meta(monkeypatch) -> None:
    body = _html(b'<meta charset="windows-1252">', _PT_LEGACY)
    payload = _fetch_bytes(monkeypatch, "text/html; charset=utf-7", body)
    assert _PT_TEXT in payload["extracted_text"]


def test_html_http_equiv_without_pragma_does_not_select(monkeypatch) -> None:
    head = b'<meta content="text/html; charset=windows-1252">'
    payload = _fetch_bytes(monkeypatch, "text/html", _html(head, _PT_LEGACY))
    assert "�" in payload["extracted_text"]


def test_non_html_bodies_with_legacy_bytes_are_unchanged(monkeypatch) -> None:
    body = b'<meta charset="windows-1252">' + _PT_LEGACY
    for content_type in ("application/json", "application/xml", "text/plain"):
        payload = _fetch_bytes(monkeypatch, content_type, body)
        assert _PT_TEXT not in payload["extracted_text"], content_type
        assert "\ufffd" in payload["extracted_text"], content_type


def test_html_meta_charset_attribute_overrides_earlier_content(monkeypatch) -> None:
    head = (
        b'<meta content="text/html; charset=utf-8" http-equiv="content-type"'
        b' charset="windows-1252">'
    )
    payload = _fetch_bytes(monkeypatch, "text/html", _html(head, _PT_LEGACY))
    assert _PT_TEXT in payload["extracted_text"]
