import asyncio
import importlib.metadata
import logging
from unittest.mock import Mock

import httpx2
import pytest

import mxmap
import mxmap.resolver
from mxmap import AsyncClassifier, Check, Provider, SignalKind
from mxmap._normalize import normalize_domain
from mxmap.resolver import DnsResolver, RdType
from tests.fakes import (
    NO_TENANT,
    TENANT_ID,
    TENANT_JSON,
    FakeResolver,
    HttpStub,
)

_S = SignalKind
_P = Provider
_C = Check

AS_MICROSOFT = "8075 | US | arin | 1994-10-04 | MICROSOFT-CORP-MSN-AS-BLOCK - Microsoft Corporation, US"
MS365_RECORDS: dict[str, list[str]] = {
    "example.com|MX": ["10 example-com.mail.protection.outlook.com"],
    "example.com|TXT": ["MS=ms12345678", "v=spf1 include:spf.protection.outlook.com -all"],
    "selector1._domainkey.example.com|CNAME": ["selector1-example-com._domainkey.example.onmicrosoft.com"],
    "selector2._domainkey.example.com|CNAME": [],
    "google._domainkey.example.com|CNAME": [],
    "google2048._domainkey.example.com|CNAME": [],
    "google._domainkey.example.com|TXT": [],
    "autodiscover.example.com|CNAME": ["autodiscover.outlook.com"],
    "_autodiscover._tcp.example.com|SRV": [],
    "example-com.mail.protection.outlook.com|A": ["52.101.1.1"],
    "1.1.101.52.origin.asn.cymru.com|TXT": ["8075 | 52.96.0.0/12 | US | arin | 2015-01-01"],
    "AS8075.asn.cymru.com|TXT": [AS_MICROSOFT],
}
GOOGLE_RECORDS: dict[str, list[str]] = {
    "google.example|MX": ["5 alt1.aspmx.l.google.com", "1 aspmx.l.google.com"],
    "google.example|TXT": ["v=spf1 include:_spf.google.com ~all"],
    "aspmx.l.google.com|A": ["142.250.1.1"],
}
GATEWAY_RECORDS: dict[str, list[str]] = {
    "gateway.example|MX": ["10 mx.seppmail.cloud"],
    "gateway.example|TXT": ["v=spf1 include:spf.protection.outlook.com -all"],
    "selector1._domainkey.gateway.example|CNAME": ["selector1-gateway-example._domainkey.gateway.onmicrosoft.com"],
    "mx.seppmail.cloud|A": ["192.0.2.1"],
}
DOMESTIC_RECORDS: dict[str, list[str]] = {
    "domestic.example|MX": ["10 mail.domestic.example"],
    "domestic.example|TXT": ["v=spf1 a ~all"],
    "mail.domestic.example|A": ["195.186.1.1"],
    "1.1.186.195.origin.asn.cymru.com|TXT": ["3303 | 195.186.0.0/16 | CH | ripencc | 1999-01-01"],
}
ALL_RECORDS = {**MS365_RECORDS, **GOOGLE_RECORDS, **GATEWAY_RECORDS, **DOMESTIC_RECORDS}


def _kinds(result: mxmap.ClassificationResult) -> list[tuple[SignalKind, Provider]]:
    return [(e.kind, e.provider) for e in result.evidence]


@pytest.fixture
def tenant() -> HttpStub:
    return HttpStub(tenant=[(200, TENANT_JSON)])


def _verdict_fields(result: mxmap.ClassificationResult) -> dict[str, object]:
    """Every field that the extended check does not own."""
    return result.model_dump(exclude={"extended", "tenant_id", "tenant_region", "failed_checks"})


async def test_classify_end_to_end() -> None:
    resolver = FakeResolver(MS365_RECORDS, strict=True)
    clf = AsyncClassifier(resolver=resolver)
    assert clf.extended is False
    result = await clf.classify(" Example.COM. ")
    assert result.domain == "example.com"
    assert result.provider is _P.MS365
    assert result.score == pytest.approx(0.96, abs=1e-9)
    assert result.rule == "mx_spf"
    assert result.mx_hosts == ["example-com.mail.protection.outlook.com"]
    assert result.mx_owner_countries == ["us"]
    assert result.spf_record == "v=spf1 include:spf.protection.outlook.com -all"
    assert result.hq_country == "us"
    assert _kinds(result) == [
        (_S.MX, _P.MS365),
        (_S.SPF, _P.MS365),
        (_S.DKIM, _P.MS365),
        (_S.AUTODISCOVER, _P.MS365),
        (_S.ASN, _P.MS365),
    ]
    name = "MICROSOFT-CORP-MSN-AS-BLOCK - Microsoft Corporation, US"
    assert [(n.host, n.asn, n.as_name, n.owner_country) for n in result.mx_networks] == [
        ("example-com.mail.protection.outlook.com", 8075, name, "us")
    ]
    # a default run is not extended: it fills none of the fields of the extended check
    assert result.extended is False
    assert (result.tenant_id, result.tenant_region, result.failed_checks) == (None, None, [])
    assert resolver.unused_keys() == set()
    assert resolver.calls.count(("example.com", "TXT")) == 1


async def test_a_default_run_sends_no_request(tenant: HttpStub) -> None:
    """Public DNS only: even with a client at hand, no request leaves."""
    async with tenant.client() as client:
        result = await AsyncClassifier(resolver=FakeResolver(MS365_RECORDS), http_client=client).classify("example.com")
    assert tenant.requests == []
    assert result.extended is False


async def test_an_extended_run_adds_its_fields_and_changes_no_other(tenant: HttpStub) -> None:
    default = await AsyncClassifier(resolver=FakeResolver(MS365_RECORDS)).classify("example.com")
    resolver = FakeResolver(MS365_RECORDS, strict=True)
    async with tenant.client() as client:
        clf = AsyncClassifier(resolver=resolver, extended=True, http_client=client)
        assert clf.extended is True
        result = await clf.classify("example.com")
    assert result.extended is True
    assert (result.tenant_id, result.tenant_region) == (TENANT_ID, "EU")
    assert _verdict_fields(result) == _verdict_fields(default)
    assert resolver.unused_keys() == set()
    [request] = tenant.requests
    assert str(request.url) == "https://login.microsoftonline.com/example.com/v2.0/.well-known/openid-configuration"


async def test_a_domain_without_a_tenant() -> None:
    stub = HttpStub(tenant=[NO_TENANT])
    async with stub.client() as client:
        clf = AsyncClassifier(resolver=FakeResolver(DOMESTIC_RECORDS), extended=True, http_client=client)
        result = await clf.classify("domestic.example")
    assert (result.tenant_id, result.tenant_region) == (None, None)
    assert (result.provider, result.hq_country, result.mx_owner_countries) == (_P.OTHER, None, ["ch"])
    assert len(stub.requests) == 1


async def test_a_tenant_adds_no_country() -> None:
    """A Swiss mail host with a Microsoft tenant gives ch: the tenant holds no mail."""
    async with HttpStub().client() as client:
        clf = AsyncClassifier(resolver=FakeResolver(DOMESTIC_RECORDS), extended=True, http_client=client)
        result = await clf.classify("domestic.example")
    assert (result.provider, result.tenant_id) == (_P.OTHER, TENANT_ID)
    assert (result.mx_owner_countries, result.hq_country) == (["ch"], None)


PREFERENCE_RECORDS: dict[str, list[str]] = {
    # The backup sorts first by name, so alphabetical order put it in front.
    "pref.example|MX": ["50 aaa.seppmail.cloud", "10 zzz.mail.example.ch"],
    "pref.example|TXT": ["v=spf1 a ~all"],
}


async def test_mx_records_follow_the_preference_not_the_name() -> None:
    """The preferred host leads."""
    resolver = FakeResolver(PREFERENCE_RECORDS)
    result = await AsyncClassifier(resolver=resolver).classify("pref.example")
    assert result.mx_records == [
        mxmap.MxRecord(preference=10, host="zzz.mail.example.ch"),
        mxmap.MxRecord(preference=50, host="aaa.seppmail.cloud"),
    ]
    assert result.mx_hosts == ["zzz.mail.example.ch", "aaa.seppmail.cloud"]
    assert resolver.unused_keys() == set()


NULL_MX_RECORDS: dict[str, list[str]] = {
    "nomail.example|MX": ["0 "],  # RFC 7505: the domain accepts no mail
    "nomail.example|TXT": ["v=spf1 ip4:203.0.113.9 -all"],
}


async def test_null_mx_leaves_no_host_to_probe_or_to_score() -> None:
    """The empty host is nothing to look up, and it is no MX host to answer ``other`` for."""
    resolver = FakeResolver(NULL_MX_RECORDS)
    result = await AsyncClassifier(resolver=resolver).classify("nomail.example")
    assert result.null_mx is True
    assert (result.mx_records, result.mx_hosts, result.mx_owner_countries) == ([], [], [])
    assert _kinds(result) == []
    assert (result.provider, result.rule, result.score) == (_P.UNKNOWN, "no_mx", 0.0)
    assert result.hq_country is None
    assert resolver.unused_keys() == set()
    assert not [call for call in resolver.calls if call[0] == ""]


async def test_a_domain_without_mx_records_is_not_a_null_mx() -> None:
    """Empty ``mx_records`` alone does not mean no mail. ``null_mx`` tells the two apart."""
    result = await AsyncClassifier(resolver=FakeResolver()).classify("nomx.example")
    assert (result.mx_records, result.null_mx) == ([], False)


async def test_complete_result_has_no_failed_lookups() -> None:
    result = await AsyncClassifier(resolver=FakeResolver(MS365_RECORDS)).classify("example.com")
    assert result.failed_lookups == []
    assert result.incomplete is False


async def test_failed_spf_lookup_is_recorded_once() -> None:
    resolver = FakeResolver(MS365_RECORDS, failures=["example.com|TXT"])
    result = await AsyncClassifier(resolver=resolver).classify("example.com")
    assert resolver.calls.count(("example.com", "TXT")) == 1
    assert result.failed_lookups == ["example.com/TXT"]
    assert result.incomplete is True
    assert (result.provider, result.rule) == (_P.MS365, "mx_only")
    assert result.spf_record == ""
    assert result.mx_hosts == ["example-com.mail.protection.outlook.com"]
    assert _kinds(result) == [
        (_S.MX, _P.MS365),
        (_S.DKIM, _P.MS365),
        (_S.AUTODISCOVER, _P.MS365),
        (_S.ASN, _P.MS365),
    ]


async def test_each_record_is_looked_up_once_per_classification() -> None:
    resolver = FakeResolver(MS365_RECORDS)
    async with HttpStub().client() as client:
        await AsyncClassifier(resolver=resolver, extended=True, http_client=client).classify("example.com")
    assert sorted(resolver.calls) == sorted(set(resolver.calls))
    assert resolver.calls.count(("example.com", "TXT")) == 1


class HangingResolver(FakeResolver):
    """FakeResolver that never answers TXT queries."""

    async def resolve(self, qname: str, rdtype: RdType) -> list[str]:
        if rdtype == "TXT":
            await asyncio.sleep(60)
        return await super().resolve(qname, rdtype)


def _pending_lookup_tasks() -> list[asyncio.Task[object]]:
    return [t for t in asyncio.all_tasks() if t.get_name().startswith("mxmap:dns:") and not t.done()]


async def test_cancelled_classification_cancels_its_lookups() -> None:
    clf = AsyncClassifier(resolver=HangingResolver(MS365_RECORDS))
    task = asyncio.create_task(clf.classify("example.com"))
    await asyncio.sleep(0.01)
    assert _pending_lookup_tasks()
    task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await task
    assert _pending_lookup_tasks() == []


async def test_failed_mx_lookup_gives_an_incomplete_unknown() -> None:
    clf = AsyncClassifier(resolver=FakeResolver(DOMESTIC_RECORDS))
    complete = await clf.classify("domestic.example")
    assert (complete.provider, complete.rule, complete.failed_lookups) == (_P.OTHER, "other_mx", [])
    assert (complete.mx_owner_countries, complete.hq_country) == (["ch"], None)

    resolver = FakeResolver(DOMESTIC_RECORDS, failures=["domestic.example|MX"])
    result = await AsyncClassifier(resolver=resolver).classify("domestic.example")
    assert (result.provider, result.rule, result.score) == (_P.UNKNOWN, "no_mx", 0.0)
    assert (result.mx_owner_countries, result.hq_country) == ([], None)
    assert result.mx_hosts == []
    assert result.spf_record == "v=spf1 a ~all"
    assert result.failed_lookups == ["domestic.example/MX"]
    assert result.incomplete is True
    assert _kinds(result) == []


async def test_failed_lookups_inside_probes_keep_the_other_evidence() -> None:
    failures = ["selector2._domainkey.example.com|CNAME", "_autodiscover._tcp.example.com|SRV"]
    resolver = FakeResolver(MS365_RECORDS, failures=failures)
    result = await AsyncClassifier(resolver=resolver).classify("example.com")
    assert result.failed_lookups == [
        "_autodiscover._tcp.example.com/SRV",
        "selector2._domainkey.example.com/CNAME",
    ]
    assert _kinds(result) == [
        (_S.MX, _P.MS365),
        (_S.SPF, _P.MS365),
        (_S.DKIM, _P.MS365),
        (_S.AUTODISCOVER, _P.MS365),
        (_S.ASN, _P.MS365),
    ]
    assert (result.provider, result.rule) == (_P.MS365, "mx_spf")
    assert result.score == pytest.approx(0.96, abs=1e-9)


async def test_classify_beside_an_unclaimed_mx(tenant: HttpStub) -> None:
    """The DKIM CNAME names the provider behind the MX host, whatever that host is."""
    resolver = FakeResolver(GATEWAY_RECORDS)
    async with tenant.client() as client:
        clf = AsyncClassifier(resolver=resolver, extended=True, http_client=client)
        result = await clf.classify("gateway.example")
    assert (result.provider, result.rule) == (_P.MS365, "spf_other_mx")
    assert result.score == pytest.approx(0.72, abs=1e-9)
    assert _kinds(result) == [(_S.SPF, _P.MS365), (_S.DKIM, _P.MS365)]
    assert (result.mx_owner_countries, result.hq_country) == ([], "us")
    assert result.tenant_id == TENANT_ID


async def test_mx_hosts_that_nobody_claims_are_other() -> None:
    clf = AsyncClassifier(resolver=FakeResolver(DOMESTIC_RECORDS))
    result = await clf.classify("domestic.example")
    assert (result.provider, result.rule, result.score) == (_P.OTHER, "other_mx", 0.80)
    assert _kinds(result) == []
    assert (result.mx_owner_countries, result.hq_country) == (["ch"], None)


COUNTRIES_RECORDS: dict[str, list[str]] = {
    "countries.example|MX": ["20 second.countries.example", "10 first.countries.example"],
    "countries.example|TXT": [],
    "first.countries.example|A": ["203.0.113.1", "203.0.113.2"],
    "second.countries.example|A": ["203.0.113.3", "203.0.113.4"],
    "1.113.0.203.origin.asn.cymru.com|TXT": ["64501 | 203.0.113.0/26 | DE | ripencc | 2010-01-01"],
    "2.113.0.203.origin.asn.cymru.com|TXT": ["64502 | 203.0.113.0/26 | CH | ripencc | 2010-01-01"],
    "3.113.0.203.origin.asn.cymru.com|TXT": ["64503 | 203.0.113.0/26 | DE | ripencc | 2010-01-01"],
    "4.113.0.203.origin.asn.cymru.com|TXT": ["64504 | 203.0.113.0/26 |  | ripencc | 2010-01-01"],
}


async def test_mx_owner_countries_are_the_sorted_set_of_every_host() -> None:
    """Every MX host counts, each country once, sorted. The order of DNS answers changes nothing."""
    resolver = FakeResolver(COUNTRIES_RECORDS)
    result = await AsyncClassifier(resolver=resolver).classify("countries.example")
    assert result.mx_hosts == ["first.countries.example", "second.countries.example"]
    assert result.mx_owner_countries == ["ch", "de"]
    assert (result.provider, result.hq_country) == (_P.OTHER, None)
    assert resolver.unused_keys() == set()

    reordered = {**COUNTRIES_RECORDS, "first.countries.example|A": ["203.0.113.2", "203.0.113.1"]}
    clf = AsyncClassifier(resolver=FakeResolver(reordered))
    assert (await clf.classify("countries.example")).mx_owner_countries == ["ch", "de"]


GOOGLE_KEY = "v=DKIM1; k=rsa; p=MIGfMA0GCSqGSIb3DQEBAQUAA4GNADCBiQKBgQCeaLfcj7zdLlf8U+HmEV9SvLcrh"


async def test_a_published_key_alone_elects_nobody() -> None:
    """A key at ``google._domainkey`` names no provider: a website builder can publish one for every customer."""
    resolver = FakeResolver(
        {
            "example.com|MX": ["10 mx1.jimdo.com"],
            "example.com|TXT": ["v=spf1 include:sendgrid.net include:emailsrvr.com ~all"],
            "google._domainkey.example.com|TXT": [GOOGLE_KEY],
            "mx1.jimdo.com|A": ["192.0.2.1"],
        }
    )
    result = await AsyncClassifier(resolver=resolver).classify("example.com")
    assert (result.provider, result.rule, result.score) == (_P.OTHER, "other_mx", 0.80)
    assert _kinds(result) == [(_S.DKIM_KEY, _P.GOOGLE)]  # recorded as evidence, but it elects nobody
    assert resolver.unused_keys() == set()


async def test_a_published_key_confirms_a_provider_that_another_signal_found() -> None:
    records: dict[str, list[str]] = {
        "example.com|MX": ["10 aspmx.l.google.com"],
        "example.com|TXT": ["v=spf1 include:_spf.google.com ~all"],
        "google._domainkey.example.com|TXT": [],
        "aspmx.l.google.com|A": ["142.250.1.1"],
    }
    without = await AsyncClassifier(resolver=FakeResolver(records)).classify("example.com")
    assert (without.provider, without.rule) == (_P.GOOGLE, "mx_spf")
    assert without.score == pytest.approx(0.90, abs=1e-9)

    resolver = FakeResolver({**records, "google._domainkey.example.com|TXT": [GOOGLE_KEY]})
    with_key = await AsyncClassifier(resolver=resolver).classify("example.com")
    assert (with_key.provider, with_key.rule) == (_P.GOOGLE, "mx_spf")
    assert with_key.score == pytest.approx(0.92, abs=1e-9)  # one confirmation signal


def test_default_resolver_is_a_dns_resolver() -> None:
    fake = FakeResolver()
    assert AsyncClassifier(resolver=fake).resolver is fake
    assert isinstance(AsyncClassifier().resolver, DnsResolver)


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        ("Example.COM.", "example.com"),
        ("  sub.example.ch ", "sub.example.ch"),
        ("xn--bcher-kva.ch", "xn--bcher-kva.ch"),
        ("münchen.de", "xn--mnchen-3ya.de"),
        ("a" * 63 + ".example", "a" * 63 + ".example"),
    ],
    ids=["case-and-dot", "whitespace", "punycode", "idna", "longest-label"],
)
def test_normalize_domain(raw: str, expected: str) -> None:
    assert normalize_domain(raw) == expected


@pytest.mark.parametrize(
    "raw",
    [
        "",
        "   ",
        ".",
        "...",
        ".example.com",
        "example..com",
        "example.com..",
        "user@example.com",
        "http://example.com",
        "exa mple.com",
        "example.com:25",
        "customer.example?x=1",
        "a#b.example",
        "a\x01b.example",
        "-bad-.example",
        "_dmarc.example",
        "a" * 64 + ".example",
        ".".join(["a" * 61] * 5),  # 309 characters, every label valid
    ],
    ids=[
        "empty",
        "blank",
        "dot",
        "dots",
        "leading-dot",
        "empty-label",
        "two-trailing-dots",
        "email",
        "url",
        "space",
        "port",
        "query",
        "fragment",
        "control-character",
        "hyphen-at-the-ends",
        "underscore",
        "label-too-long",
        "name-too-long",
    ],
)
def test_normalize_domain_rejects(raw: str) -> None:
    with pytest.raises(ValueError, match="invalid domain"):
        normalize_domain(raw)


async def test_classify_rejects_bad_input() -> None:
    clf = AsyncClassifier(resolver=FakeResolver())
    with pytest.raises(ValueError, match="invalid domain"):
        await clf.classify("bad domain")


async def test_classify_survives_a_microsoft_failure(caplog: pytest.LogCaptureFixture) -> None:
    """An unreachable Microsoft endpoint must not fail the domain: it cannot change the verdict."""
    stub = HttpStub(tenant=[httpx2.ConnectError("refused")])
    with caplog.at_level(logging.WARNING, logger="mxmap"):
        async with stub.client() as client:
            clf = AsyncClassifier(resolver=FakeResolver(ALL_RECORDS), extended=True, http_client=client)
            failed = await clf.classify("example.com")
    # A lost answer degrades to the run that never asked, and the result says which check got no answer.
    default = await AsyncClassifier(resolver=FakeResolver(ALL_RECORDS)).classify("example.com")
    assert _verdict_fields(failed) == _verdict_fields(default)
    assert (failed.extended, failed.tenant_id) == (True, None)
    assert failed.failed_checks == [Check.TENANT]
    assert failed.incomplete is True
    assert failed.failed_lookups == []
    assert failed.provider is _P.MS365
    assert "Tenant request for example.com failed" in caplog.text


async def test_an_answered_check_is_not_a_failed_check() -> None:
    stub = HttpStub(tenant=[NO_TENANT])
    async with stub.client() as client:
        clf = AsyncClassifier(resolver=FakeResolver(DOMESTIC_RECORDS), extended=True, http_client=client)
        result = await clf.classify("domestic.example")
    assert (result.failed_checks, result.incomplete) == ([], False)
    lost = HttpStub(tenant=[httpx2.ConnectError("refused")])
    async with lost.client() as client:
        clf = AsyncClassifier(resolver=FakeResolver(DOMESTIC_RECORDS), extended=True, http_client=client)
        assert (await clf.classify("domestic.example")).failed_checks == [Check.TENANT]


async def test_an_extended_classifier_context_owns_a_client(monkeypatch: pytest.MonkeyPatch, tenant: HttpStub) -> None:
    client = tenant.client()
    monkeypatch.setattr("mxmap.classifier.httpx2.AsyncClient", lambda: client)
    async with AsyncClassifier(resolver=FakeResolver(MS365_RECORDS), extended=True) as clf:
        assert clf._owned_client is client
        assert (await clf.classify("example.com")).tenant_id == TENANT_ID
        assert (await clf.classify("example.com")).tenant_id == TENANT_ID
        assert not client.is_closed  # one client for every call in the context
    assert clf._owned_client is None
    assert client.is_closed


async def test_a_default_classifier_opens_no_client(monkeypatch: pytest.MonkeyPatch) -> None:
    opened = Mock()
    monkeypatch.setattr("mxmap.classifier.httpx2.AsyncClient", opened)
    async with AsyncClassifier(resolver=FakeResolver(GOOGLE_RECORDS)) as clf:
        assert clf._owned_client is None
        assert (await clf.classify("google.example")).provider is _P.GOOGLE
    assert (await AsyncClassifier(resolver=FakeResolver(GOOGLE_RECORDS)).classify("google.example")).extended is False
    opened.assert_not_called()


async def test_an_extended_classify_outside_a_context_opens_a_temporary_client(
    monkeypatch: pytest.MonkeyPatch, tenant: HttpStub
) -> None:
    client = tenant.client()
    monkeypatch.setattr("mxmap.classifier.httpx2.AsyncClient", lambda: client)
    result = await AsyncClassifier(resolver=FakeResolver(MS365_RECORDS), extended=True).classify("example.com")
    assert result.tenant_id == TENANT_ID
    assert client.is_closed


async def test_classifier_context_keeps_an_injected_client(tenant: HttpStub) -> None:
    client = tenant.client()
    async with AsyncClassifier(resolver=FakeResolver(), extended=True, http_client=client) as clf:
        assert clf._owned_client is None
    assert not client.is_closed
    await client.aclose()


def test_version_and_exports() -> None:
    assert mxmap.__version__ == importlib.metadata.version("mxmap")
    assert all(hasattr(mxmap, name) for name in mxmap.__all__)
    assert any(isinstance(h, logging.NullHandler) for h in logging.getLogger("mxmap").handlers)


def test_public_api() -> None:
    assert mxmap.__all__ == [
        "AsyncClassifier",
        "Check",
        "ClassificationResult",
        "Evidence",
        "MxRecord",
        "Network",
        "Provider",
        "SignalKind",
        "__version__",
    ]


def test_dns_names_live_in_the_resolver_module_only() -> None:
    """The top level holds the classification vocabulary. DNS stays in `mxmap.resolver`."""
    for name in ("DnsResolver", "DnsLookupError", "Resolver", "RdType"):
        assert not hasattr(mxmap, name), f"{name} is re-exported from the package again"
        assert hasattr(mxmap.resolver, name)
    assert not hasattr(mxmap, "OPTIONAL_SIGNALS")
