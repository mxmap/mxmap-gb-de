import asyncio
import logging
from typing import Any

import httpx2
import pytest

from mxmap import Evidence, Network, Provider, SignalKind
from mxmap.probes import (
    _CymruRecord,
    _fetch,
    _parse_as_name,
    _parse_cymru,
    _spf_lookup_count,
    extract_spf_evidence,
    lookup_spf_raw,
    probe_asn,
    probe_autodiscover,
    probe_dkim,
    probe_dkim_key,
    probe_mx,
    probe_spf,
    probe_tenant,
    spf_targets,
)
from tests.fakes import (
    NO_TENANT,
    TENANT_ID,
    TENANT_JSON,
    FakeResolver,
    HttpStub,
)

CYMRU_MS365 = "8075 | 40.96.0.0/12 | US | arin | 2015-01-01"
CYMRU_CH = "3303 | 195.186.0.0/16 | CH | ripencc | 1999-01-01"
CYMRU_NO_CC = "64512 | 10.0.0.0/8 |  | other | "


def _kinds(evidence: list[Evidence]) -> list[tuple[SignalKind, Provider]]:
    return [(e.kind, e.provider) for e in evidence]


@pytest.mark.parametrize(
    ("records", "expected"),
    [
        (
            ["google-site-verification=abc", "v=spf1 include:spf.protection.outlook.com ~all"],
            "v=spf1 include:spf.protection.outlook.com ~all",
        ),
        (["V=SPF1 -all"], "V=SPF1 -all"),
        (["google-site-verification=abc123"], ""),
        ([], ""),
        (["v=spf1 include:_spf.google.com -all", "v=spf1 include:spf.protection.outlook.com -all"], ""),
        (["v=spf10 include:spf.protection.outlook.com -all"], ""),
        (["v=spf1include:spf.hornetsecurity.com-all"], ""),
    ],
    ids=["second-record", "upper-case", "no-spf", "no-txt", "two-records", "spf10", "no-space"],
)
async def test_lookup_spf_raw(records: list[str], expected: str) -> None:
    resolver = FakeResolver({"example.com|TXT": records})
    assert await lookup_spf_raw(resolver, "example.com") == expected


@pytest.mark.parametrize(
    ("host", "provider"),
    [
        ("example-com.mail.protection.outlook.com", Provider.MS365),
        ("example-com.mx.microsoft", Provider.MS365),
        ("siselen-ch.mail.eo.outlook.com", Provider.MS365),
        ("aspmx.l.google.com", Provider.GOOGLE),
        ("smtp.google.com", Provider.GOOGLE),
        ("alt1.aspmx.l.google.com", Provider.GOOGLE),
        ("aspmx2.googlemail.com", Provider.GOOGLE),
        ("inbound-smtp.eu-west-1.amazonaws.com", Provider.AWS),
        ("mx.custom-host.ch", None),
        ("mail.protection.outlook.com.attacker.example", None),
        ("mx.notgooglemail.com", None),
        ("ec2-3-120-1-2.eu-central-1.compute.amazonaws.com", None),
    ],
    ids=[
        "ms365-protection",
        "ms365-mx-microsoft",
        "ms365-eo",
        "google-aspmx",
        "google-smtp",
        "google-alt",
        "google-googlemail",
        "aws",
        "no-match",
        "lookalike-suffix",
        "lookalike-label",
        "ec2-host",
    ],
)
def test_probe_mx(host: str, provider: Provider | None) -> None:
    results = probe_mx([host])
    if provider is None:
        assert results == []
    else:
        expected = Evidence(
            kind=SignalKind.MX,
            provider=provider,
            detail=f"MX {host} matches {provider.value}",
            value=host,
        )
        assert results == [expected]


def test_probe_mx_empty() -> None:
    assert probe_mx([]) == []


@pytest.mark.parametrize(
    ("spf", "expected"),
    [
        ("v=spf1 include:spf.protection.outlook.com ~all", [(SignalKind.SPF, Provider.MS365)]),
        (
            "v=spf1 include:_spf.google.com include:amazonses.com -all",
            [(SignalKind.SPF, Provider.GOOGLE), (SignalKind.SPF, Provider.AWS)],
        ),
        ("v=spf1 INCLUDE:_spf.google.com -all", [(SignalKind.SPF, Provider.GOOGLE)]),
        ("v=spf1 include:custom.example.com -all", []),
        ("v=spf1 a mx -all", []),
        ("", []),
        ("v=spf1 redirect=_spf.google.com", [(SignalKind.SPF, Provider.GOOGLE)]),
        ("v=spf1 +include:spf.protection.outlook.com -all", [(SignalKind.SPF, Provider.MS365)]),
        ("v=spf1 ?include:spf.protection.outlook.com -all", []),
        ("v=spf1 -include:spf.protection.outlook.com -all", []),
        ("v=spf1 -all include:spf.protection.outlook.com", []),
        ("v=spf1 -all redirect=spf.protection.outlook.com", []),
        ("v=spf1 redirect=spf.protection.outlook.com ~all", []),
    ],
    ids=[
        "ms365",
        "google-and-aws",
        "upper-case-directive",
        "unknown-include",
        "no-include",
        "empty",
        "redirect",
        "pass-qualifier",
        "neutral-qualifier",
        "fail-qualifier",
        "include-after-all",
        "redirect-after-all",
        "redirect-with-all",
    ],
)
def test_extract_spf_evidence(spf: str, expected: list[tuple[SignalKind, Provider]]) -> None:
    results = extract_spf_evidence(spf)
    assert _kinds(results) == expected
    assert all(e.value in spf and "include:" not in e.value for e in results)


def test_extract_spf_evidence_detail() -> None:
    [ev] = extract_spf_evidence("v=spf1 include:spf.protection.outlook.com ~all")
    assert ev.detail == "SPF include:spf.protection.outlook.com matches ms365"


def test_extract_spf_evidence_detail_names_the_whole_chain() -> None:
    [ev] = extract_spf_evidence("v=spf1 include:spf.protection.outlook.com ~all", chain=("spf-basics.zh.ch",))
    assert ev.detail == "SPF include:spf-basics.zh.ch → spf.protection.outlook.com matches ms365"


@pytest.mark.parametrize(
    ("spf", "expected"),
    [
        ("v=spf1 include:a.example redirect=b.example", ["a.example", "b.example"]),
        ("v=spf1 INCLUDE:A.Example -all", ["a.example"]),
        ("v=spf1 ~include:a.example -all", []),
        ("v=spf1 include:a.example redirect=b.example -all", ["a.example"]),
        ("v=spf1 include:a.example -all include:b.example", ["a.example"]),
        ("v=spf1 ip4:1.2.3.4 a mx ptr exists:%{i}.e.example -all", []),
        ("", []),
    ],
    ids=[
        "include-and-redirect",
        "upper-case",
        "qualifier",
        "redirect-with-all",
        "include-after-all",
        "other-mechanisms",
        "empty",
    ],
)
def test_spf_targets(spf: str, expected: list[str]) -> None:
    assert spf_targets(spf) == expected


@pytest.mark.parametrize(
    ("spf", "expected"),
    [
        ("v=spf1 include:a.example include:b.example -all", 2),
        ("v=spf1 redirect=a.example", 1),
        ("v=spf1 a mx ptr exists:e.example -all", 4),
        ("v=spf1 ip4:1.2.3.4 ip6:2001:db8::1 -all", 0),
        ("v=spf1 a:mail.example mx:mail.example -all", 2),
        ("v=spf1 -include:a.example ~mx -all", 2),
        ("v=spf1 include:a.example -all include:b.example redirect=c.example", 1),
    ],
    ids=[
        "includes",
        "redirect",
        "bare-mechanisms",
        "addresses-only",
        "mechanisms-with-argument",
        "qualifiers-cost-the-same",
        "nothing-after-all",
    ],
)
def test_spf_lookup_count(spf: str, expected: int) -> None:
    assert _spf_lookup_count(spf) == expected


async def test_probe_spf_follows_a_target_in_the_domain_namespace() -> None:
    """The provider is one level down, in a record the domain owner wrote."""
    resolver = FakeResolver(
        {
            "zh.ch|TXT": ["v=spf1 include:spf-basics.zh.ch -all"],
            "spf-basics.zh.ch|TXT": ["v=spf1 include:spf.protection.outlook.com -all"],
        }
    )
    spf = await probe_spf(resolver, "zh.ch")
    assert spf.record == "v=spf1 include:spf-basics.zh.ch -all"
    assert _kinds(spf.evidence) == [(SignalKind.SPF, Provider.MS365)]
    assert spf.evidence[0].detail == "SPF include:spf-basics.zh.ch → spf.protection.outlook.com matches ms365"
    assert spf.evidence[0].value == "spf.protection.outlook.com"


async def test_probe_spf_matches_a_foreign_target_but_does_not_follow_it() -> None:
    """A foreign record names the senders of its own owner. Its includes are not the domain's."""
    resolver = FakeResolver({"zh.ch|TXT": ["v=spf1 include:_spf.atlassian.net -all"]})
    spf = await probe_spf(resolver, "zh.ch")
    assert spf.evidence == []
    assert ("_spf.atlassian.net", "TXT") not in resolver.calls


async def test_probe_spf_keeps_the_evidence_of_a_foreign_target() -> None:
    resolver = FakeResolver({"zh.ch|TXT": ["v=spf1 include:spf.protection.outlook.com -all"]})
    spf = await probe_spf(resolver, "zh.ch")
    assert _kinds(spf.evidence) == [(SignalKind.SPF, Provider.MS365)]
    assert ("spf.protection.outlook.com", "TXT") not in resolver.calls


async def test_probe_spf_skips_a_macro_target() -> None:
    """A macro target is a template. It is not a name that resolves."""
    resolver = FakeResolver({"e.example|TXT": ["v=spf1 include:%{i}.spf.e.example -all"]})
    spf = await probe_spf(resolver, "e.example")
    assert spf.evidence == []
    assert resolver.calls == [("e.example", "TXT")]


async def test_probe_spf_stops_on_a_loop() -> None:
    resolver = FakeResolver(
        {
            "e.example|TXT": ["v=spf1 include:a.e.example -all"],
            "a.e.example|TXT": ["v=spf1 include:e.example include:a.e.example -all"],
        }
    )
    spf = await probe_spf(resolver, "e.example")
    assert spf.evidence == []
    assert resolver.calls == [("e.example", "TXT"), ("a.e.example", "TXT")]


def _spf_tree(includes: int) -> dict[str, list[str]]:
    """An apex with ``includes`` subdomain includes, each of which includes Google."""
    apex = "v=spf1 " + " ".join(f"include:s{n}.e.example" for n in range(includes)) + " -all"
    records = {"e.example|TXT": [apex]}
    return records | {f"s{n}.e.example|TXT": ["v=spf1 include:_spf.google.com -all"] for n in range(includes)}


async def test_probe_spf_follows_ten_lookups() -> None:
    """RFC 7208 allows ten DNS-querying mechanisms. An apex with ten includes spends exactly those."""
    resolver = FakeResolver(_spf_tree(10))
    spf = await probe_spf(resolver, "e.example")
    assert _kinds(spf.evidence) == [(SignalKind.SPF, Provider.GOOGLE)] * 10
    assert len(resolver.calls) == 11


async def test_probe_spf_stops_at_the_lookup_limit() -> None:
    """An apex with eleven includes is over the limit, so nothing is followed."""
    resolver = FakeResolver(_spf_tree(11))
    spf = await probe_spf(resolver, "e.example")
    assert spf.evidence == []
    assert resolver.calls == [("e.example", "TXT")]


async def test_probe_spf_returns_the_evidence_in_level_order() -> None:
    resolver = FakeResolver(
        {
            "e.example|TXT": ["v=spf1 include:amazonses.com include:a.e.example -all"],
            "a.e.example|TXT": ["v=spf1 include:_spf.google.com include:b.e.example -all"],
            "b.e.example|TXT": ["v=spf1 include:spf.protection.outlook.com -all"],
        }
    )
    spf = await probe_spf(resolver, "e.example")
    assert _kinds(spf.evidence) == [
        (SignalKind.SPF, Provider.AWS),
        (SignalKind.SPF, Provider.GOOGLE),
        (SignalKind.SPF, Provider.MS365),
    ]
    assert spf.evidence[-1].detail == "SPF include:a.e.example → b.e.example → spf.protection.outlook.com matches ms365"


async def test_probe_spf_without_a_record() -> None:
    resolver = FakeResolver({"e.example|TXT": []})
    assert await probe_spf(resolver, "e.example") == ("", [])


async def test_probe_dkim_ms365_queries_every_selector() -> None:
    target = "selector1-example-com._domainkey.tenant.onmicrosoft.com"
    resolver = FakeResolver({"selector1._domainkey.example.com|CNAME": [target]})
    [ev] = await probe_dkim(resolver, "example.com")
    assert ev == Evidence(
        kind=SignalKind.DKIM,
        provider=Provider.MS365,
        detail=f"DKIM selector1._domainkey.example.com CNAME → {target}",
        value=target,
    )
    selectors = ("selector1", "selector2", "google", "google2048")
    assert resolver.calls == [(f"{s}._domainkey.example.com", "CNAME") for s in selectors]


async def test_probe_dkim_ms365_matches_the_newer_target() -> None:
    """Microsoft moved new tenants to ``<tenant>.<x>-v1.dkim.mail.microsoft``; ``wattwil.ch`` has one."""
    target = "selector1-wattwil-ch._domainkey.wattwil.r-v1.dkim.mail.microsoft"
    resolver = FakeResolver({"selector1._domainkey.wattwil.ch|CNAME": [target]})
    assert _kinds(await probe_dkim(resolver, "wattwil.ch")) == [(SignalKind.DKIM, Provider.MS365)]


async def test_probe_dkim_google() -> None:
    resolver = FakeResolver({"google._domainkey.example.com|CNAME": ["dkim._domainkey.google.com"]})
    assert _kinds(await probe_dkim(resolver, "example.com")) == [(SignalKind.DKIM, Provider.GOOGLE)]


async def test_probe_dkim_no_match() -> None:
    resolver = FakeResolver({"selector1._domainkey.example.com|CNAME": ["dkim.custom.example"]})
    assert await probe_dkim(resolver, "example.com") == []


GOOGLE_KEY = "v=DKIM1; k=rsa; p=MIGfMA0GCSqGSIb3DQEBAQUAA4GNADCBiQKBgQCeaLfcj7zdLlf8U+HmEV9SvLcrh"


async def test_probe_dkim_key_reads_the_published_key() -> None:
    resolver = FakeResolver({"google._domainkey.example.com|TXT": [GOOGLE_KEY]})
    [ev] = await probe_dkim_key(resolver, "example.com")
    assert ev == Evidence(
        kind=SignalKind.DKIM_KEY,
        provider=Provider.GOOGLE,
        detail="DKIM key published at google._domainkey.example.com",
        value=GOOGLE_KEY,
    )
    # Only the `google` selector holds a key. `google2048` is read as a CNAME by `probe_dkim`.
    assert resolver.calls == [("google._domainkey.example.com", "TXT")]


@pytest.mark.parametrize(
    ("txt", "reason"),
    [
        ("v=DKIM1; p=", "revoked key, RFC 6376 section 3.6.1"),
        ("k=rsa; p=MIGfMA0GCSqGSIb3", "no v= tag"),
        ("v=spf1 include:ispgateway.de ~all", "wildcard TXT answers with the apex SPF record"),
        ("google-site-verification=abc", "not a DKIM record"),
        ("", "empty record"),
    ],
)
async def test_probe_dkim_key_ignores(txt: str, reason: str) -> None:
    resolver = FakeResolver({"google._domainkey.example.com|TXT": [txt]})
    assert await probe_dkim_key(resolver, "example.com") == [], reason


async def test_probe_dkim_key_without_records() -> None:
    assert await probe_dkim_key(FakeResolver(), "example.com") == []


async def test_probe_autodiscover_cname_and_srv() -> None:
    resolver = FakeResolver(
        {
            "autodiscover.example.com|CNAME": ["autodiscover.outlook.com"],
            "_autodiscover._tcp.example.com|SRV": ["autodiscover.outlook.com", "mail.custom.example"],
        }
    )
    results = await probe_autodiscover(resolver, "example.com")
    assert [e.detail for e in results] == [
        "autodiscover CNAME → autodiscover.outlook.com",
        "autodiscover SRV → autodiscover.outlook.com",
    ]
    assert _kinds(results) == [(SignalKind.AUTODISCOVER, Provider.MS365)] * 2
    assert [e.value for e in results] == ["autodiscover.outlook.com"] * 2


async def test_probe_autodiscover_no_match() -> None:
    resolver = FakeResolver({"autodiscover.example.com|CNAME": ["mail.custom.example"]})
    assert await probe_autodiscover(resolver, "example.com") == []


async def test_probe_autodiscover_matches_a_per_tenant_target() -> None:
    """Microsoft publishes per-tenant targets such as ``a51280.d.outlook.com``."""
    resolver = FakeResolver({"autodiscover.example.com|CNAME": ["a51280.d.outlook.com"]})
    results = await probe_autodiscover(resolver, "example.com")
    assert _kinds(results) == [(SignalKind.AUTODISCOVER, Provider.MS365)]
    assert results[0].detail == "autodiscover CNAME → a51280.d.outlook.com"


TENANT_URL = "https://login.microsoftonline.com/example.com/v2.0/.well-known/openid-configuration"


async def test_probe_tenant_reads_the_discovery_document() -> None:
    stub = HttpStub(tenant=[(200, TENANT_JSON)])
    async with stub.client() as client:
        lookup = await probe_tenant("example.com", client=client)
    [request] = stub.requests
    assert str(request.url) == TENANT_URL
    assert lookup == (TENANT_ID, "EU", False)


async def test_probe_tenant_upper_case_guid_and_missing_region() -> None:
    body = {"issuer": f"https://login.microsoftonline.com/{TENANT_ID.upper()}/v2.0", "tenant_region_scope": ""}
    async with HttpStub(tenant=[(200, body)]).client() as client:
        lookup = await probe_tenant("example.com", client=client)
    assert (lookup.tenant_id, lookup.region) == (TENANT_ID, None)


async def test_probe_tenant_400_is_no_tenant_and_no_retry(caplog: pytest.LogCaptureFixture) -> None:
    """Microsoft answers 400 for a domain that no tenant verified. It is an answer, not a failure."""
    stub = HttpStub(tenant=[NO_TENANT])
    with caplog.at_level(logging.WARNING, logger="mxmap"):
        async with stub.client() as client:
            lookup = await probe_tenant("example.com", client=client, retry_wait=0)
    assert lookup == (None, None, False)
    assert len(stub.requests) == 1
    assert caplog.text == ""


@pytest.mark.parametrize(
    "body",
    [{"issuer": "https://login.microsoftonline.com/common/v2.0"}, {"tenant_region_scope": "EU"}, {}, [1, 2], 5],
    ids=["no-guid", "no-issuer", "empty", "list", "number"],
)
async def test_probe_tenant_without_a_tenant_guid(body: Any) -> None:
    async with HttpStub(tenant=[(200, body)]).client() as client:
        assert await probe_tenant("example.com", client=client) == (None, None, False)


async def test_probe_tenant_retries_once_then_succeeds() -> None:
    stub = HttpStub(tenant=[(503, {}), (200, TENANT_JSON)])
    async with stub.client() as client:
        lookup = await probe_tenant("example.com", client=client, retry_wait=0)
    assert lookup.tenant_id == TENANT_ID
    assert len(stub.requests) == 2


@pytest.mark.parametrize(
    "spec",
    [(503, {}), httpx2.ConnectError("refused"), httpx2.ReadTimeout("slow")],
    ids=["http-503", "connect-error", "timeout"],
)
async def test_probe_tenant_warns_and_gives_up_after_the_last_attempt(
    spec: tuple[int, Any] | Exception, caplog: pytest.LogCaptureFixture
) -> None:
    """A lost tenant answer costs the two tenant fields, so it warns instead of failing the domain."""
    stub = HttpStub(tenant=[spec])
    with caplog.at_level(logging.WARNING, logger="mxmap"):
        async with stub.client() as client:
            assert await probe_tenant("example.com", client=client, retry_wait=0) == (None, None, True)
    assert len(stub.requests) == 2
    assert "Tenant request for example.com failed" in caplog.text


async def test_probe_tenant_warns_on_a_non_json_answer(caplog: pytest.LogCaptureFixture) -> None:
    stub = HttpStub(tenant=[(200, "<html>not json</html>")])
    with caplog.at_level(logging.WARNING, logger="mxmap"):
        async with stub.client() as client:
            assert await probe_tenant("example.com", client=client) == (None, None, True)
    assert "Tenant answer for example.com is not JSON" in caplog.text


async def test_fetch_rejects_zero_attempts() -> None:
    async with HttpStub().client() as client:
        with pytest.raises(ValueError, match="attempts"):
            await _fetch(client, TENANT_URL, answers=frozenset({200}), attempts=0, retry_wait=0, timeout=1.0)


@pytest.mark.parametrize(
    ("txt", "expected"),
    [
        ("3303 | 193.5.224.0/20 | CH | ripencc | 1997-05-26", _CymruRecord((3303,), "ch")),
        ("8075 | 40.96.0.0/12 | US | arin | 2015-01-01", _CymruRecord((8075,), "us")),
        ("19836 396549 396555 | 198.41.0.0/24 | US | arin | 1993-01-04", _CymruRecord((19836, 396549, 396555), "us")),
        ("64512 | 10.0.0.0/8 |  | other | ", _CymruRecord((64512,), "")),
        ("3303 | 195.186.0.0/16", None),
        ("abc | 193.5.224.0/20 | CH | ripencc | 1997-05-26", None),
        (" | 10.0.0.0/8 | US | arin | ", None),
        ("", None),
    ],
    ids=["ch", "us", "multi-origin", "no-country", "too-few-parts", "bad-asn", "no-asn", "empty"],
)
def test_parse_cymru(txt: str, expected: _CymruRecord | None) -> None:
    assert _parse_cymru(txt) == expected


async def test_probe_asn_provider_and_countries() -> None:
    resolver = FakeResolver(
        {
            "mx1.example.com|A": ["40.97.1.1"],
            "1.1.97.40.origin.asn.cymru.com|TXT": [CYMRU_MS365],
            "mx2.example.com|A": ["195.186.1.1", "195.186.1.2", "10.0.0.1", "40.97.1.1"],
            "1.1.186.195.origin.asn.cymru.com|TXT": [CYMRU_CH],
            "2.1.186.195.origin.asn.cymru.com|TXT": ["garbage"],
            "1.0.0.10.origin.asn.cymru.com|TXT": [CYMRU_NO_CC],
        }
    )
    evidence, countries, networks = await probe_asn(resolver, ["mx1.example.com", "mx2.example.com", "mx3.example.com"])
    assert [(e.provider, e.detail, e.value) for e in evidence] == [
        (Provider.MS365, "ASN 8075 matches ms365", "8075"),
        (Provider.MS365, "ASN 8075 matches ms365", "8075"),
    ]
    assert all(e.kind is SignalKind.ASN for e in evidence)
    # sorted, each country once; a record without a country adds none
    assert countries == ["ch", "us"]
    assert [(n.host, n.address, n.asn, n.owner_country) for n in networks] == [
        ("mx1.example.com", "40.97.1.1", 8075, "us"),
        ("mx2.example.com", "10.0.0.1", 64512, None),
        ("mx2.example.com", "195.186.1.1", 3303, "ch"),
        ("mx2.example.com", "195.186.1.2", None, None),
        ("mx2.example.com", "40.97.1.1", 8075, "us"),
    ]
    assert resolver.calls.count(("AS8075.asn.cymru.com", "TXT")) == 1


async def test_probe_asn_multi_origin_prefix() -> None:
    resolver = FakeResolver(
        {
            "mx.example.com|A": ["198.41.0.4"],
            "4.0.41.198.origin.asn.cymru.com|TXT": ["8075 396549 | 198.41.0.0/24 | US | arin | 1993-01-04"],
        }
    )
    evidence, countries, networks = await probe_asn(resolver, ["mx.example.com"])
    assert [(e.provider, e.detail, e.value) for e in evidence] == [
        (Provider.MS365, "ASN 8075 matches ms365", "8075"),
    ]
    assert countries == ["us"]
    assert [n.asn for n in networks] == [8075, 396549]


async def test_probe_asn_without_data() -> None:
    resolver = FakeResolver({"mx.example.com|A": ["192.0.2.1"]})
    lookup = await probe_asn(resolver, ["mx.example.com", "other.example"])
    assert (lookup.evidence, lookup.owner_countries) == ([], [])
    assert lookup.networks == [Network(host="mx.example.com", address="192.0.2.1")]
    assert await probe_asn(resolver, []) == ([], [], [])


class _PeakResolver:
    """Resolver that answers ``[]`` after yielding to the loop and records the peak number of open lookups."""

    def __init__(self) -> None:
        self.open = 0
        self.peak = 0

    async def resolve(self, qname: str, rdtype: str) -> list[str]:
        self.open += 1
        self.peak = max(self.peak, self.open)
        try:
            for _ in range(3):
                await asyncio.sleep(0)
        finally:
            self.open -= 1
        return []


async def test_probe_dkim_queries_the_selectors_concurrently() -> None:
    resolver = _PeakResolver()
    assert await probe_dkim(resolver, "example.com") == []
    assert resolver.peak == 4


async def test_probe_asn_resolves_the_hosts_concurrently() -> None:
    resolver = _PeakResolver()
    assert await probe_asn(resolver, ["a.example", "b.example", "c.example"]) == ([], [], [])
    assert resolver.peak == 3


@pytest.mark.parametrize(
    ("txt", "expected"),
    [
        (
            "3303 | CH | ripencc | 1997-05-26 | SWISSCOM - Swisscom (Schweiz) AG, CH",
            "SWISSCOM - Swisscom (Schweiz) AG, CH",
        ),
        ("8075 | US | arin | 1994-10-04 | MICROSOFT-CORP-MSN-AS-BLOCK, US", "MICROSOFT-CORP-MSN-AS-BLOCK, US"),
        ("3303 | CH | ripencc | 1997-05-26", ""),
        ("", ""),
    ],
    ids=["swisscom", "microsoft", "too-few-parts", "empty"],
)
def test_parse_as_name(txt: str, expected: str) -> None:
    assert _parse_as_name(txt) == expected


AS_SWISSCOM = "3303 | CH | ripencc | 1997-05-26 | SWISSCOM - Swisscom (Schweiz) AG, CH"
AS_MICROSOFT = "8075 | US | arin | 1994-10-04 | MICROSOFT-CORP-MSN-AS-BLOCK - Microsoft Corporation, US"


async def test_probe_asn_counts_an_asn_once_per_address() -> None:
    """Team Cymru answers one record per covering prefix. This address gets three for AS21449."""
    resolver = FakeResolver(
        {
            "mx.geneve.example|A": ["193.134.183.201"],
            "201.183.134.193.origin.asn.cymru.com|TXT": [
                "21449 | 193.134.183.0/24 | CH | ripencc | 1997-05-28",
                "21449 | 193.134.176.0/20 | CH | ripencc | 1997-05-28",
                "21449 | 193.134.176.0/21 | CH | ripencc | 1997-05-28",
            ],
            "AS21449.asn.cymru.com|TXT": ["21449 | CH | ripencc | 2001-11-09 | ETATGE - Etat de Geneve, CH"],
        }
    )
    lookup = await probe_asn(resolver, ["mx.geneve.example"])
    assert lookup.networks == [
        Network(
            host="mx.geneve.example",
            address="193.134.183.201",
            asn=21449,
            as_name="ETATGE - Etat de Geneve, CH",
            owner_country="ch",
        )
    ]
    assert resolver.calls.count(("AS21449.asn.cymru.com", "TXT")) == 1
