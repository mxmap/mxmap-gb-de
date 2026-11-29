"""Test doubles for the resolver and the HTTP endpoints, and a full result for the view tests."""

from __future__ import annotations

import asyncio
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from typing import Any

import dns.rdata
import httpx2

from mxmap import AsyncClassifier, ClassificationResult, MxRecord, Network, Provider
from mxmap.resolver import DnsLookupError, RdType

TENANT_ID = "75a34008-d7d1-4924-8e78-31fea86f6e68"
TENANT_JSON: dict[str, Any] = {
    "issuer": f"https://login.microsoftonline.com/{TENANT_ID}/v2.0",
    "tenant_region_scope": "EU",
    "cloud_instance_name": "microsoftonline.com",
}
"""An OpenID discovery document of a verified domain, as ``login.microsoftonline.com`` answers it."""

NO_TENANT: tuple[int, dict[str, Any]] = (400, {"error": "invalid_tenant", "error_description": "AADSTS90002"})
"""The answer for a domain that no tenant verified."""


AS_MICROSOFT_NAME = "MICROSOFT-CORP-MSN-AS-BLOCK - Microsoft Corporation, US"
AS_SWISSCOM_NAME = "SWISSCOM - Swisscom (Schweiz) AG, CH"


def result(domain: str = "a.example", **overrides: Any) -> ClassificationResult:
    """A full result of an extended run, for the view and command tests.

    A Microsoft 365 domain: one MX host at Microsoft and a tenant in the EU region.
    """
    fields: dict[str, Any] = {
        "provider": Provider.MS365,
        "score": 0.94,
        "rule": "mx_spf",
        "mx_records": [MxRecord(preference=10, host=f"mx.{domain}")],
        "mx_owner_countries": ["us"],
        "mx_networks": [
            Network(host=f"mx.{domain}", address="52.101.1.1", asn=8075, as_name=AS_MICROSOFT_NAME, owner_country="us")
        ],
        "domain": domain,
        "hq_country": "us",
        "extended": True,
        "tenant_id": TENANT_ID,
        "tenant_region": "EU",
    }
    return ClassificationResult(**{**fields, **overrides})


NOT_EXTENDED: dict[str, Any] = {
    "extended": False,
    "tenant_id": None,
    "tenant_region": None,
}
"""The overrides that turn `result` into the result of a default run."""


def framed_rows(text: str) -> list[list[str]]:
    """The cells of every row of a framed rich table in ``text``, without the frame. The border lines are dropped."""
    return [[cell.strip() for cell in line.split("│")[1:-1]] for line in text.splitlines() if "│" in line]


def _key(qname: str, rdtype: str) -> str:
    return f"{qname.lower().rstrip('.')}|{rdtype.upper()}"


class FakeResolver:
    """In-memory `Resolver` backed by a ``"qname|rdtype": [records]`` mapping.

    Keys in ``failures`` raise `DnsLookupError` instead of answering.

    A non-zero ``delay`` makes `resolve` suspend, which is what a real lookup does. Without it
    every answer is ready before the caller yields, so lookups that run at the same time and
    lookups that run one after another are indistinguishable and ``max_inflight`` stays 1.
    """

    def __init__(
        self,
        records: Mapping[str, Sequence[str]] | None = None,
        *,
        strict: bool = False,
        failures: Iterable[str] = (),
        delay: float = 0.0,
    ) -> None:
        self._records = {_key(*key.split("|", 1)): list(value) for key, value in (records or {}).items()}
        self._failures = {_key(*key.split("|", 1)) for key in failures}
        self._strict = strict
        self._delay = delay
        self._used: set[str] = set()
        self.calls: list[tuple[str, str]] = []
        self.inflight = 0
        self.max_inflight = 0

    async def resolve(self, qname: str, rdtype: RdType) -> list[str]:
        self.calls.append((qname, rdtype))
        self.inflight += 1
        self.max_inflight = max(self.max_inflight, self.inflight)
        try:
            if self._delay:
                await asyncio.sleep(self._delay)
            key = _key(qname, rdtype)
            if key in self._failures:
                raise DnsLookupError(qname, rdtype)
            if key in self._records:
                self._used.add(key)
                return list(self._records[key])
            if self._strict:
                raise KeyError(key)
            return []
        finally:
            self.inflight -= 1

    def unused_keys(self) -> set[str]:
        return set(self._records) - self._used


class DelayedResolver(FakeResolver):
    """FakeResolver that sleeps before answering MX queries of the given domains."""

    def __init__(self, records: dict[str, list[str]], delays: dict[str, float]) -> None:
        super().__init__(records)
        self._delays = delays

    async def resolve(self, qname: str, rdtype: RdType) -> list[str]:
        if rdtype == "MX" and qname in self._delays:
            await asyncio.sleep(self._delays[qname])
        return await super().resolve(qname, rdtype)


class CountingResolver(FakeResolver):
    """FakeResolver that records how many classifications are in flight at once.

    It counts MX lookups, one per classification, so the count is domains and not lookups. The
    base class tracks lookups in `FakeResolver.max_inflight`, which is the other measure.
    """

    def __init__(self, records: dict[str, list[str]]) -> None:
        super().__init__(records)
        self.domains_inflight = 0
        self.max_domains_inflight = 0

    async def resolve(self, qname: str, rdtype: RdType) -> list[str]:
        if rdtype != "MX":
            return await super().resolve(qname, rdtype)
        self.domains_inflight += 1
        self.max_domains_inflight = max(self.max_domains_inflight, self.domains_inflight)
        try:
            await asyncio.sleep(0.01)
            return await super().resolve(qname, rdtype)
        finally:
            self.domains_inflight -= 1


@dataclass
class FakeUpstream:
    """`Upstream` that returns fixed rdata or raises, after an optional delay."""

    result: Iterable[dns.rdata.Rdata] = ()
    error: Exception | None = None
    delay: float = 0.0
    calls: int = 0
    inflight: int = 0
    max_inflight: int = 0

    async def resolve(self, qname: str, rdtype: str) -> Iterable[dns.rdata.Rdata]:
        self.calls += 1
        self.inflight += 1
        self.max_inflight = max(self.max_inflight, self.inflight)
        try:
            if self.delay:
                await asyncio.sleep(self.delay)
            if self.error is not None:
                raise self.error
            return self.result
        finally:
            self.inflight -= 1


Spec = tuple[int, Any] | Exception
"""One canned answer: ``(status, body)`` or an exception to raise. A ``str`` body is text; any
other body is JSON."""


@dataclass
class HttpStub:
    """`httpx2.MockTransport` handler for ``login.microsoftonline.com``: the specs in order, repeating the last."""

    tenant: Sequence[Spec] = ((200, TENANT_JSON),)
    requests: list[httpx2.Request] = field(default_factory=list)

    def __call__(self, request: httpx2.Request) -> httpx2.Response:
        self.requests.append(request)
        return _response(self.tenant[min(len(self.requests), len(self.tenant)) - 1])

    def client(self) -> httpx2.AsyncClient:
        return httpx2.AsyncClient(transport=httpx2.MockTransport(self))


def _response(spec: Spec) -> httpx2.Response:
    if isinstance(spec, Exception):
        raise spec
    status, body = spec
    if isinstance(body, str):
        return httpx2.Response(status, text=body)
    return httpx2.Response(status, json=body)


async def replay(cassette: Mapping[str, Any], *, delay: float = 0.0) -> tuple[ClassificationResult, FakeResolver]:
    """Classify the domain of a golden cassette with all network traffic replayed from it.

    The cassette holds ``domain``, ``dns`` (``"qname|rdtype": [records]``), and ``http``: the
    ``tenant`` answer of an extended run, as ``{"status", "json"}``.

    Returns:
        The result and the strict `FakeResolver` that served it, so the caller can check
        ``unused_keys()``.
    """
    resolver = FakeResolver(cassette["dns"], strict=True, delay=delay)
    tenant = cassette["http"]["tenant"]
    stub = HttpStub(tenant=[(tenant["status"], tenant["json"])])
    async with stub.client() as client:
        classifier = AsyncClassifier(resolver=resolver, extended=True, http_client=client)
        result = await classifier.classify(cassette["domain"])
    return result, resolver
