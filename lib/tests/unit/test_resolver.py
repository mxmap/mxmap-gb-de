import asyncio
import logging
from collections.abc import Iterable
from dataclasses import dataclass, field

import dns.asyncresolver
import dns.message
import dns.rdata
import dns.resolver
import dns.rrset
import pytest

from mxmap import MxRecord
from mxmap.resolver import (
    DEFAULT_NAMESERVERS,
    DnsLookupError,
    DnsResolver,
    MxLookup,
    lookup_mx,
    normalise_rdata,
)
from tests.fakes import FakeResolver, FakeUpstream


def _rrset(rdtype: str, *texts: str) -> dns.rrset.RRset:
    return dns.rrset.from_text_list("example.com.", 300, "IN", rdtype, list(texts))


@pytest.mark.parametrize(
    ("rdtype", "text", "expected"),
    [
        ("MX", "10 Mail.Example.COM.", "10 mail.example.com"),
        ("CNAME", "Target.Example.com.", "target.example.com"),
        ("SRV", "0 5 443 Autodiscover.Outlook.com.", "autodiscover.outlook.com"),
        ("TXT", '"v=spf1 include:_spf.google.com" " -all"', "v=spf1 include:_spf.google.com -all"),
        ("A", "192.0.2.1", "192.0.2.1"),
        ("AAAA", "2001:db8::1", "2001:db8::1"),
    ],
    ids=["mx", "cname", "srv", "txt", "a", "aaaa"],
)
def test_normalise_rdata(rdtype: str, text: str, expected: str) -> None:
    assert normalise_rdata(_rrset(rdtype, text)[0]) == expected


def test_normalise_rdata_ignores_undecodable_txt() -> None:
    rdata = dns.rdata.from_text("IN", "TXT", '"v=spf1 \\255 -all"')
    assert normalise_rdata(rdata) == "v=spf1  -all"


def _exc(cls: type[Exception]) -> Exception:
    return cls()


@pytest.mark.parametrize(
    ("errors", "expected", "calls"),
    [
        ([_exc(dns.resolver.NXDOMAIN)], [], [1, 0]),
        ([_exc(dns.resolver.NoAnswer)], [], [1, 0]),
        ([_exc(dns.resolver.NoNameservers)], ["192.0.2.1"], [1, 1]),
        ([_exc(dns.resolver.LifetimeTimeout)], ["192.0.2.1"], [1, 1]),
        ([None], ["192.0.2.1"], [1, 0]),
    ],
    ids=[
        "nxdomain-terminal",
        "noanswer-terminal",
        "nonameservers-falls-through",
        "timeout-falls-through",
        "first-answers",
    ],
)
async def test_fallback_chain(errors: list[Exception | None], expected: list[str], calls: list[int]) -> None:
    first = FakeUpstream(result=_rrset("A", "192.0.2.1"), error=errors[0])
    second = FakeUpstream(result=_rrset("A", "192.0.2.1"))
    resolver = DnsResolver(upstreams=[first, second])
    assert await resolver.resolve("example.com", "A") == expected
    assert [first.calls, second.calls] == calls


@dataclass
class _TypeBoundUpstream:
    """An upstream that answers some record types and fails on others, like a forwarder that drops big answers."""

    answers: frozenset[str]
    calls: list[str] = field(default_factory=list)

    async def resolve(self, qname: str, rdtype: str) -> Iterable[dns.rdata.Rdata]:
        self.calls.append(rdtype)
        if rdtype not in self.answers:
            raise dns.resolver.LifetimeTimeout
        return _rrset(rdtype, "192.0.2.1" if rdtype == "A" else '"v=spf1 -all"')


@dataclass
class _FlakyUpstream:
    """An upstream that drops the first ``drops`` queries and answers afterwards."""

    drops: int
    calls: int = 0

    async def resolve(self, qname: str, rdtype: str) -> Iterable[dns.rdata.Rdata]:
        self.calls += 1
        if self.calls <= self.drops:
            raise dns.resolver.LifetimeTimeout
        return _rrset("A", "192.0.2.1")


async def test_upstream_that_answers_only_some_types_is_still_used_for_those() -> None:
    """The chain falls through per query, so a partly broken upstream still carries what it can."""
    first = _TypeBoundUpstream(answers=frozenset({"A", "MX"}))
    second = _TypeBoundUpstream(answers=frozenset({"A", "MX", "TXT"}))
    resolver = DnsResolver(upstreams=[first, second])

    assert await resolver.resolve("example.com", "A") == ["192.0.2.1"]
    assert second.calls == []

    assert await resolver.resolve("example.com", "TXT") == ["v=spf1 -all"]
    assert (first.calls, second.calls) == (["A", "TXT"], ["TXT"])


async def test_a_failure_does_not_demote_an_upstream_for_later_queries() -> None:
    """Every query starts at the head of the chain: a dropped query says nothing about the next one."""
    first = _FlakyUpstream(drops=2)
    second = FakeUpstream(result=_rrset("A", "192.0.2.1"))
    resolver = DnsResolver(upstreams=[first, second])

    for _ in range(4):
        assert await resolver.resolve("example.com", "A") == ["192.0.2.1"]

    assert first.calls == 4, "the first upstream is asked every time, not demoted after a failure"
    assert second.calls == 2, "and only the two dropped queries reach the second"


async def test_all_upstreams_exhausted_raises_and_warns(caplog: pytest.LogCaptureFixture) -> None:
    resolver = DnsResolver(upstreams=[FakeUpstream(error=OSError("down")), FakeUpstream(error=OSError("down"))])
    with caplog.at_level(logging.WARNING, logger="mxmap"), pytest.raises(DnsLookupError) as info:
        await resolver.resolve("example.com", "TXT")
    assert (info.value.qname, info.value.rdtype) == ("example.com", "TXT")
    assert str(info.value) == "DNS example.com/TXT: all upstreams exhausted"
    assert "DNS example.com/TXT: all upstreams exhausted" in caplog.text


async def test_the_answering_upstream_is_logged(caplog: pytest.LogCaptureFixture) -> None:
    """The debug log tells which upstream answered, and an NXDOMAIN is an answer too."""
    first = FakeUpstream(error=OSError("down"))
    resolver = DnsResolver(upstreams=[first, FakeUpstream(result=_rrset("A", "192.0.2.1"))])
    with caplog.at_level(logging.DEBUG, logger="mxmap"):
        assert await resolver.resolve("example.com", "A") == ["192.0.2.1"]
        first.error = _exc(dns.resolver.NXDOMAIN)
        assert await resolver.resolve("gone.example", "A") == []
    assert "DNS example.com/A: upstream 0 failed: OSError('down')" in caplog.text
    assert "DNS example.com/A: upstream 1 answered 1 records" in caplog.text
    assert "DNS gone.example/A: upstream 0 answered 0 records" in caplog.text


async def test_unexpected_upstream_error_propagates() -> None:
    """A bug must not look like an unreachable upstream, so it does not fall through."""
    first = FakeUpstream(error=TypeError("bug"))
    second = FakeUpstream(result=_rrset("A", "192.0.2.1"))
    with pytest.raises(TypeError, match="bug"):
        await DnsResolver(upstreams=[first, second]).resolve("example.com", "A")
    assert second.calls == 0


async def test_no_upstreams_raises() -> None:
    with pytest.raises(DnsLookupError):
        await DnsResolver(upstreams=[]).resolve("example.com", "A")


async def test_records_are_normalised_in_answer_order() -> None:
    upstream = FakeUpstream(result=_rrset("MX", "20 b.example.com.", "10 a.example.com."))
    resolver = DnsResolver(upstreams=[upstream])
    assert await resolver.resolve("example.com", "MX") == ["20 b.example.com", "10 a.example.com"]


async def test_concurrency_is_bounded() -> None:
    upstream = FakeUpstream(result=_rrset("A", "192.0.2.1"), delay=0.01)
    resolver = DnsResolver(upstreams=[upstream], max_concurrency=2)
    await asyncio.gather(*(resolver.resolve("example.com", "A") for _ in range(6)))
    assert upstream.calls == 6
    assert upstream.max_inflight == 2


def test_semaphore_survives_a_second_event_loop() -> None:
    upstream = FakeUpstream(result=_rrset("A", "192.0.2.1"), delay=0.001)
    resolver = DnsResolver(upstreams=[upstream], max_concurrency=1)

    async def run() -> list[list[str]]:
        return list(await asyncio.gather(resolver.resolve("a.example", "A"), resolver.resolve("b.example", "A")))

    assert asyncio.run(run()) == [["192.0.2.1"], ["192.0.2.1"]]
    assert asyncio.run(run()) == [["192.0.2.1"], ["192.0.2.1"]]
    assert upstream.max_inflight == 1


def test_max_concurrency_must_be_positive() -> None:
    with pytest.raises(ValueError, match="max_concurrency"):
        DnsResolver(upstreams=[], max_concurrency=0)


def test_default_construction_builds_the_fallback_chain() -> None:
    resolver = DnsResolver()
    upstreams = resolver.upstreams
    assert len(upstreams) == len(DEFAULT_NAMESERVERS)
    caches = set()
    for upstream, servers in zip(upstreams, DEFAULT_NAMESERVERS, strict=True):
        assert isinstance(upstream, dns.asyncresolver.Resolver)
        assert upstream.timeout == 1.0
        assert upstream.lifetime == 2.0
        assert (upstream.edns, upstream.payload) == (0, dns.message.DEFAULT_EDNS_PAYLOAD)
        caches.add(id(upstream.cache))
        if servers is not None:
            assert upstream.nameservers == list(servers)
    assert len(caches) == 1


def test_missing_system_resolver_is_skipped(monkeypatch: pytest.MonkeyPatch) -> None:
    class NoSystemResolver(dns.asyncresolver.Resolver):
        def __init__(self, filename: str = "/etc/resolv.conf", configure: bool = True) -> None:
            if configure:
                raise dns.resolver.NoResolverConfiguration
            super().__init__(filename, configure)

    monkeypatch.setattr(dns.asyncresolver, "Resolver", NoSystemResolver)
    resolver = DnsResolver(timeout=1.0, lifetime=2.0)
    assert len(resolver.upstreams) == len(DEFAULT_NAMESERVERS) - 1
    assert all(isinstance(u, NoSystemResolver) for u in resolver.upstreams)


async def test_lookup_mx_sorts_by_preference_then_host() -> None:
    """The preference wins over the host name, so a backup MX never comes first."""
    records = ["30 alpha.example.com", "10 zulu.example.com", "10 mike.example.com"]
    resolver = FakeResolver({"example.com|MX": records})
    assert await lookup_mx(resolver, "example.com") == MxLookup(
        [
            MxRecord(preference=10, host="mike.example.com"),
            MxRecord(preference=10, host="zulu.example.com"),
            MxRecord(preference=30, host="alpha.example.com"),
        ],
        False,
    )
    assert await lookup_mx(resolver, "nomx.example") == MxLookup([], False)


async def test_lookup_mx_assumes_preference_zero_without_one() -> None:
    """A custom `Resolver` that returns bare hosts ties on preference and sorts by host."""
    resolver = FakeResolver({"example.com|MX": ["mx2.example.com", "mx1.example.com"]})
    assert await lookup_mx(resolver, "example.com") == MxLookup(
        [MxRecord(preference=0, host="mx1.example.com"), MxRecord(preference=0, host="mx2.example.com")],
        False,
    )


@pytest.mark.parametrize("record", ["0 ", ""], ids=["with-preference", "bare"])
async def test_lookup_mx_drops_a_null_mx_and_flags_it(record: str) -> None:
    """RFC 7505 ``MX 0 .`` normalises to an empty host, which is nothing to probe."""
    resolver = FakeResolver({"example.com|MX": [record]})
    assert await lookup_mx(resolver, "example.com") == MxLookup([], True)


async def test_lookup_mx_keeps_the_hosts_beside_a_null_mx() -> None:
    """RFC 7505 section 3: a null MX is the only record. Beside hosts it is invalid, and the hosts take mail."""
    resolver = FakeResolver({"example.com|MX": ["0 ", "10 mx.example.com"]})
    assert await lookup_mx(resolver, "example.com") == MxLookup([MxRecord(preference=10, host="mx.example.com")], False)


async def test_lookup_mx_propagates_failures() -> None:
    resolver = FakeResolver(failures=["example.com|MX"])
    with pytest.raises(DnsLookupError):
        await lookup_mx(resolver, "example.com")
