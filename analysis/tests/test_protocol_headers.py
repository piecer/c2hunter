"""Local, in-memory controls for first-header recognition, not transport tests."""

import ssl

import pytest

from c2hunter_analysis._protocol_http import parse_http
from c2hunter_analysis._protocol_tls import parse_tls
from c2hunter_analysis.protocol_types import Header


def _request(
    target: bytes = b"/",
    *,
    method: bytes = b"GET",
    host: bytes = b"shop.test",
    fields: bytes = b"",
) -> bytes:
    return method + b" " + target + b" HTTP/1.1\r\nHost: " + host + b"\r\n" + fields + b"\r\n"


def _http(data: bytes) -> Header:
    result = parse_http(data)
    assert result is not None
    return result


def test_first_http_header_has_transient_identity_and_coarse_shape() -> None:
    request = (
        b"GET /catalog/123?edition=spring HTTP/1.1\r\n"
        b"hOsT: Shop.Test.:8080\r\nUser-Agent: Reader/1.0\r\n\r\n"
    )
    header = _http(request + b"next")
    assert header.protocol == "HTTP"
    assert header.name == "shop.test"
    assert header.consumed == len(request)
    assert header.ua and not (header.alpn or header.h2 or header.ech)
    assert header.shape == ("http-v1", "GET", 2, ("word", "decimal"), "product")
    assert hash(header.shape) == hash(tuple(header.shape))
    assert "shop.test" not in repr(header)


def test_http_requires_unambiguous_visible_header_fields() -> None:
    for fields in (
        b"HOST: shop.test\r\n",
        b"User-Agent: Reader\r\nuser-agent: Reader\r\n",
        b"User-Agent: \t\r\n",
        b" folded\r\n",
        b"\tFolded: yes\r\n",
        b"NoColon\r\n",
        b"Space : yes\r\n",
        b": missing\r\n",
        b"X-Header: a\nb\r\n",
        b"X-Header: a\rb\r\n",
        b"X-Header: \x7f\r\n",
        b"X-Header: \x80\r\n",
    ):
        result = parse_http(_request(fields=fields))
        assert result is None
    assert _http(_request(fields=b"X-Note: value\tvalue\r\n")).ua is False


def test_http_requires_one_dns_host_and_bounded_decimal_port() -> None:
    for host in (
        b"",
        b".shop.test",
        b"shop..test",
        b"shop.test..",
        b"-shop.test",
        b"203.0.113.1",
        b"[2001:db8::1]",
        b"shop.test:",
        b"shop.test:0",
        b"shop.test:+80",
        b"shop.test:65536",
        b"shop.test:" + b"8" * 5000,
        b"x" * 64 + b".test",
        b"\xff.test",
    ):
        result = parse_http(_request(host=host))
        assert result is None
    assert _http(_request(host=b"\tShop.Test:65535\t")).name == "shop.test"


def test_http_only_accepts_the_initial_complete_bounded_request() -> None:
    request = _request()
    for offset in range(len(request)):
        result = parse_http(request[:offset])
        assert result is None
    for prefix in (b"opaque", b"GET / HTTP/1.1\r\n\r\n", b"HTTP/1.1 200 OK\r\n\r\n"):
        result = parse_http(prefix + request)
        assert result is None
    budget = 16_384 - len(_request(fields=b"X: \r\n"))
    at_limit = _request(fields=b"X: " + b"a" * budget + b"\r\n")
    assert _http(at_limit).consumed == 16_384
    result = parse_http(at_limit + b"a")
    assert result is None


def test_http_shape_compares_classes_not_literal_values() -> None:
    def shape(target: bytes, agent: bytes, host: bytes = b"store.test") -> tuple[object, ...]:
        fields = b"User-Agent: " + agent + b"\r\n" if agent else b""
        return _http(_request(target, fields=fields, host=host)).shape

    base = shape(b"/docs/7?lang=en", b"Reader/1.1")
    assert base == shape(b"/news/92?lang=fr", b"Viewer/2.0", b"books.test")
    assert base == shape(b"/feed/888", b"Viewer/3.0")
    assert base != shape(b"/docs/page", b"Reader/1.1")
    assert base != shape(b"/docs/7/", b"Reader/1.1")
    assert base != shape(b"/docs/7", b"")
    browser = shape(b"/docs/7", b"Mozilla/5.0 (Example)")
    cli = shape(b"/docs/7", b"curl/8.0")
    assert len({base, browser, cli}) == 3
    assert shape(b"/v2/page.html", b"") != shape(b"/v2/page1", b"")
    assert shape(b"/part" * 100, b"") == shape(b"/item" * 9, b"")


def test_http_origin_form_and_method_subset() -> None:
    methods = (b"GET", b"HEAD", b"POST", b"PUT", b"DELETE", b"OPTIONS", b"PATCH")
    assert len({_http(_request(method=method)).shape for method in methods}) == len(methods)
    assert _http(_request(b"/some%20notes?id=4&lang=en")).name == "shop.test"
    for data in (
        _request(method=b"get"),
        _request(method=b"OTHER"),
        _request().replace(b"1.1", b"1.0"),
        _request(b"http://shop.test/"),
        _request(b"/a b"),
        _request(b"/a#fragment"),
        _request(b"/a%"),
        _request(b"/a?b=\x00"),
        _request(b"/\xff"),
    ):
        result = parse_http(data)
        assert result is None


def _greeting(name: str, version: ssl.TLSVersion, protocols: tuple[str, ...]) -> bytes:
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.minimum_version = context.maximum_version = version
    if protocols:
        context.set_alpn_protocols(list(protocols))
    outgoing = ssl.MemoryBIO()
    client = context.wrap_bio(ssl.MemoryBIO(), outgoing, server_hostname=name)
    with pytest.raises(ssl.SSLWantReadError):
        client.do_handshake()
    return outgoing.read()


def test_local_ssl_greeting_has_outer_offer_facts_only() -> None:
    for version in (ssl.TLSVersion.TLSv1_2, ssl.TLSVersion.TLSv1_3):
        protocols = ("h2", "http/1.1", "example-note")
        data = _greeting("Shop.Test", version, protocols)
        result = parse_tls(data + b"more")
        assert result is not None
        assert result.protocol == "TLS" and result.name == "shop.test"
        assert result.consumed == len(data)
        assert result.alpn and result.h2 and not result.ech and not result.ua
        assert result.shape[0] == "tls-v1"
        assert "shop.test" not in repr(result.shape)
        assert "example-note" not in repr(result.shape)
        other = parse_tls(_greeting("Book.Test", version, protocols))
        assert other is not None and other.name == "book.test"
        assert len({result.shape, other.shape}) == 1


def _vector(payload: bytes, width: int = 2) -> bytes:
    return len(payload).to_bytes(width, "big") + payload


def _record(payload: bytes) -> bytes:
    return b"\x16\x03\x03" + _vector(payload)


def test_local_ssl_greeting_can_cross_record_boundaries() -> None:
    data = _greeting("Store.test", ssl.TLSVersion.TLSv1_3, ("http/1.1",))
    original = parse_tls(data)
    assert original is not None and original.alpn and not original.h2
    handshake = data[5:]
    for cut in range(1, len(handshake)):
        split = _record(handshake[:cut]) + _record(handshake[cut:])
        result = parse_tls(split + data)
        assert result is not None
        assert result.shape == original.shape and result.name == original.name
        assert result.consumed == len(split)
    for count in (16, 17):
        prefix = b"".join(_record(bytes([b])) for b in handshake[: count - 1])
        split = prefix + _record(handshake[count - 1 :])
        result = parse_tls(split)
        assert (result is not None) == (count == 16)


def test_partial_or_noninitial_greeting_never_becomes_a_sample() -> None:
    data = _greeting("Store.test", ssl.TLSVersion.TLSv1_2, ())
    split = _record(data[5:8]) + _record(data[8:])
    for offset in range(len(split)):
        result = parse_tls(split[:offset])
        assert result is None
    for prefix in (b"opaque", _request(), _record(b""), _record(b"\x02\0\0\0")):
        result = parse_tls(prefix + data)
        assert result is None
    for wrong in (
        b"\x17" + data[1:],
        b"\x16\x03\x04" + data[3:],
        _record(data[5:-1]),
        _record(data[5:] + b"extra"),
        split[:8] + b"\x17" + split[9:],
    ):
        result = parse_tls(wrong)
        assert result is None
    at_limit = data.ljust(16_384, b".")
    accepted = parse_tls(at_limit)
    assert accepted is not None and accepted.consumed == len(data)
    result = parse_tls(at_limit + b".")
    assert result is None


def _extension(kind: int, value: bytes) -> bytes:
    return kind.to_bytes(2, "big") + _vector(value)


def _sni(host: bytes) -> bytes:
    return _extension(0, _vector(b"\0" + _vector(host)))


def _alpn(*tokens: bytes) -> bytes:
    return _extension(16, _vector(b"".join(_vector(token, 1) for token in tokens)))


def _hello(
    extensions: bytes | None = None,
    *,
    ciphers: bytes = b"\xc0\x2f",
    session: bytes = b"",
    fill: bytes = b"a",
) -> bytes:
    body = b"\x03\x03" + fill * 32 + _vector(session, 1) + _vector(ciphers) + b"\x01\x00"
    if extensions is not None:
        body += _vector(extensions)
    return _record(b"\x01" + _vector(body, 3))


def _tls(data: bytes) -> Header:
    result = parse_tls(data)
    assert result is not None
    return result


def test_missing_tls_names_and_offers_remain_unavailable() -> None:
    for data in (_hello(), _hello(b"")):
        header = _tls(data)
        assert header.name is None and not (header.alpn or header.h2 or header.ech)
    no_sni = _tls(_hello(_alpn(b"h2")))
    assert no_sni.name is None and no_sni.alpn and no_sni.h2 and not no_sni.ech
    no_alpn = _tls(_hello(_sni(b"Reader.Test")))
    assert no_alpn.name == "reader.test" and not no_alpn.alpn and not no_alpn.h2


def test_ech_marker_withholds_outer_name_even_for_an_opaque_placeholder() -> None:
    outer = _sni(b"Public.test") + _alpn(b"h2", b"http/1.1")
    visible = _tls(_hello(outer))
    assert visible.name == "public.test" and not visible.ech
    marker = _extension(0xFE0D, b"placeholder")
    hidden = _tls(_hello(outer + marker))
    assert hidden.ech and hidden.name is None
    assert hidden.alpn and hidden.h2
    assert hidden.shape != visible.shape
    assert "public.test" not in repr(hidden.shape) and "placeholder" not in repr(hidden.shape)
    alternate = _tls(_hello(_extension(0xFE0D, b"") + outer))
    assert alternate.ech and alternate.name is None and alternate.shape == hidden.shape
    unnamed = _tls(_hello(marker))
    assert unnamed.ech and unnamed.name is None


def test_opaque_values_and_private_literals_do_not_affect_tls_shape() -> None:
    one = _sni(b"Reader.Test") + _extension(0xFF10, b"example") + _alpn(b"daily")
    two = _sni(b"News.Test") + _extension(0xFF10, b"different") + _alpn(b"weekly")
    first = _tls(_hello(one, session=b"novel", fill=b"a"))
    second = _tls(_hello(two, session=b"story", fill=b"b"))
    assert first.name != second.name and first.shape == second.shape
    assert first.alpn and not first.h2
    web = _tls(_hello(one.replace(_alpn(b"daily"), _alpn(b"h2"))))
    assert first.shape != web.shape


def test_tls_shape_distinguishes_coarse_offers_not_ordered_identifiers() -> None:
    name = _sni(b"example.test")
    first = _tls(_hello(name, ciphers=b"\xc0\x2f"))
    same_family = _tls(_hello(name, ciphers=b"\xc0\x30"))
    other_family = _tls(_hello(name, ciphers=b"\x00\x9c"))
    assert first.shape == same_family.shape != other_family.shape
    groups = _extension(10, _vector(b"\x00\x17"))
    algorithms = _extension(13, _vector(b"\x04\x03"))
    group_shape = _tls(_hello(name + groups)).shape
    assert group_shape != _tls(_hello(name + algorithms)).shape
    assert group_shape == _tls(_hello(groups + name)).shape
    both = _tls(_hello(name + _alpn(b"h2", b"http/1.1")))
    reversed_order = _tls(_hello(name + _alpn(b"http/1.1", b"h2")))
    assert both.h2 and reversed_order.h2 and both.shape != reversed_order.shape


def test_tls_offered_versions_vector_must_be_complete_and_in_scope() -> None:
    def versions(payload: bytes) -> bytes:
        return _hello(_extension(43, payload))

    older = _tls(versions(_vector(b"\x03\x03", 1)))
    newer = _tls(versions(_vector(b"\x03\x04\x03\x03", 1)))
    assert older.shape != newer.shape
    for value in (
        b"",
        b"\0",
        b"\x02\x03",
        b"\x01\x03",
        b"\x02\x03\x02",
        b"\x02\x03\x03\0",
    ):
        result = parse_tls(versions(value))
        assert result is None


def test_tls_vector_limits_are_inclusive() -> None:
    tokens = tuple(bytes([n]) * 255 for n in range(1, 33))
    extensions = b"".join(_extension(0xF000 + i, b"") for i in range(128))
    ciphers = b"".join(i.to_bytes(2, "big") for i in range(1, 257))
    for allowed, excessive in (
        (_hello(session=b"a" * 32), _hello(session=b"a" * 33)),
        (_hello(ciphers=ciphers), _hello(ciphers=ciphers + b"\xc0\x2f")),
        (_hello(extensions), _hello(extensions + _sni(b"service.test"))),
        (_hello(_alpn(*tokens)), _hello(_alpn(*tokens, b"x"))),
        (_hello(_extension(0xF000, b"a" * 8192)), _hello(_extension(0xF000, b"a" * 8193))),
    ):
        accepted = parse_tls(allowed)
        assert accepted is not None and accepted.consumed == len(allowed)
        refused = parse_tls(excessive)
        assert refused is None
    # A short 33rd name must fail the count cap even if nowhere near the byte cap.
    short = parse_tls(_hello(_alpn(*(bytes([n]) for n in range(33)))))
    assert short is None
    padding = 16_384 - len(_hello(_extension(21, b"")))
    exactly = _tls(_hello(_extension(21, bytes(padding))))
    assert exactly.consumed == 16_384


def test_tls_requires_exact_framing_before_returning_any_facts() -> None:
    name = _sni(b"books.test")
    unknown = _extension(0xF001, b"opaque")
    prefix = _hello()[9:]
    for data in (
        _hello(ciphers=b""),
        _hello(ciphers=b"\xc0"),
        _hello(name + name),
        _hello(name + unknown + unknown),
        _hello(name + unknown[:-1]),
        _hello(name + b"\0"),
        _record(b"\x01" + _vector(prefix + _vector(name) + b"\0", 3)),
        _record(b"\x01" + _vector(prefix + _vector(name)[:-1], 3)),
        _record(b"\x01" + _vector(prefix[:-1], 3)),
        _record(b"\x01" + _vector(prefix[:-2] + b"\0", 3)),
        _record(b"\x01" + _vector(b"\x03\x01" + prefix[2:], 3)),
    ):
        result = parse_tls(data)
        assert result is None


def test_tls_sni_requires_one_complete_ascii_dns_name() -> None:
    valid = b"\0" + _vector(b"books.test")
    for field in (
        _sni(b""),
        _sni(b".books.test"),
        _sni(b"books.test."),
        _sni(b"books.test:443"),
        _sni(b"203.0.113.1"),
        _sni(b"\xff.test"),
        _sni(b"a" * 64 + b".test"),
        _extension(0, _vector(valid + valid)),
        _extension(0, _vector(valid[:-1])),
        _extension(0, _vector(valid) + b"\0"),
        _extension(0, _vector(b"\x01" + valid[1:])),
    ):
        result = parse_tls(_hello(field))
        assert result is None


def test_tls_alpn_requires_all_names_not_a_valid_prefix() -> None:
    valid = _vector(b"h2", 1)
    for field in (
        _alpn(),
        _alpn(b"h2", b""),
        _extension(16, _vector(valid + b"\x02a")),
        _extension(16, _vector(valid) + b"\0"),
        _alpn(b"h2") + _alpn(b"http/1.1"),
    ):
        result = parse_tls(_hello(_sni(b"books.test") + field))
        assert result is None
