"""DNS resolution with a fallback chain of upstreams."""

from __future__ import annotations

import asyncio
import logging
from collections.abc import Iterable, Sequence
from typing import Literal, NamedTuple, Protocol

import dns.asyncresolver
import dns.exception
import dns.message
import dns.rdata
import dns.rdtypes.IN.SRV
import dns.rdtypes.mxbase
import dns.rdtypes.nsbase
import dns.rdtypes.txtbase
import dns.resolver

from .models import MxRecord

logger = logging.getLogger(__name__)

RdType = Literal["A", "AAAA", "MX", "CNAME", "SRV", "TXT"]
"""The record types that a `Resolver` accepts. mxmap does not query ``AAAA`` today."""

DEFAULT_NAMESERVERS: tuple[tuple[str, ...] | None, ...] = (
    None,
    ("9.9.9.9", "149.112.112.112"),
    ("1.1.1.1", "1.0.0.1"),
)
"""The default fallback chain: the system resolver, then Quad9, then Cloudflare."""


class DnsLookupError(Exception):
    """A DNS lookup got no answer from any upstream. NXDOMAIN and NoAnswer are answers, not failures.

    `AsyncClassifier` catches it, treats the lookup as empty, and lists it in
    `ClassificationResult.failed_lookups`. A custom resolver raises it.

    Attributes:
        qname: The name that was queried.
        rdtype: The record type.
    """

    def __init__(self, qname: str, rdtype: str) -> None:
        super().__init__(f"DNS {qname}/{rdtype}: all upstreams exhausted")
        self.qname = qname
        self.rdtype = rdtype


class Resolver(Protocol):
    """The interface that mxmap uses for DNS queries.

    Return ``[]`` for NXDOMAIN and NoAnswer. Raise `DnsLookupError` when the lookup fails.
    Do not raise anything else. A resolver that never raises reports no failures.
    """

    async def resolve(self, qname: str, rdtype: RdType) -> list[str]:
        """Return the records of ``qname`` as normalised strings, in answer order.

        Args:
            qname: The name to query.
            rdtype: The record type.

        Returns:
            MX: the preference and the exchange host, as ``"10 mail.example.com"``. CNAME and
            SRV: the target hosts. TXT: the joined strings. A and AAAA: the addresses. Hosts
            are in lower case without the trailing dot.

        Raises:
            DnsLookupError: When the lookup fails.
        """
        ...


class Upstream(Protocol):
    """One DNS backend. ``dns.asyncresolver.Resolver`` satisfies this protocol."""

    async def resolve(self, qname: str, rdtype: str) -> Iterable[dns.rdata.Rdata]:
        """Resolve ``qname``, or raise a ``dns.resolver`` exception."""
        ...


def normalise_rdata(rdata: dns.rdata.Rdata) -> str:
    """Convert one dnspython record to the string form of `Resolver.resolve`. Other types give ``str(rdata)``."""
    if isinstance(rdata, dns.rdtypes.mxbase.MXBase):
        return f"{rdata.preference} {str(rdata.exchange).rstrip('.').lower()}"
    if isinstance(rdata, (dns.rdtypes.nsbase.NSBase, dns.rdtypes.IN.SRV.SRV)):
        return str(rdata.target).rstrip(".").lower()
    if isinstance(rdata, dns.rdtypes.txtbase.TXTBase):
        return b"".join(rdata.strings).decode("utf-8", errors="ignore")
    return str(rdata)


def _build_upstreams(
    nameservers: Sequence[Sequence[str] | None],
    timeout: float,
    lifetime: float,
) -> list[Upstream]:
    """Build one dnspython resolver per entry. All of them share one cache and announce EDNS0."""
    cache = dns.resolver.Cache()
    upstreams: list[Upstream] = []
    for servers in nameservers:
        if servers is None:
            try:
                resolver = dns.asyncresolver.Resolver()
            except dns.resolver.NoResolverConfiguration:
                logger.debug("system resolver is not configured; skipped")
                continue
        else:
            resolver = dns.asyncresolver.Resolver(configure=False)
            resolver.nameservers = list(servers)
        resolver.timeout = timeout
        resolver.lifetime = lifetime
        resolver.cache = cache
        # dnspython announces no EDNS0, which caps a UDP answer at 512 bytes. Most of the TXT
        # records mxmap reads are larger, so the default truncates and retries over TCP: three
        # round trips where one would do. 1232 is the DNS Flag Day 2020 payload size.
        resolver.use_edns(0, 0, dns.message.DEFAULT_EDNS_PAYLOAD)
        upstreams.append(resolver)
    return upstreams


class DnsResolver:
    """A resolver with a fallback chain, a shared cache, and a concurrency bound.

    The resolver can be reused across ``asyncio.run()`` calls.

    Args:
        nameservers: One entry per upstream, in fallback order. ``None`` is the system resolver.
        timeout: The timeout of one query attempt, in seconds. Raise it for a single upstream,
            which has nothing to fall through to.
        lifetime: The total time for one query against one upstream, across its addresses and
            its retries, in seconds.
        max_concurrency: The maximum number of queries in flight. Public resolvers rate limit
            per source address, so lower it for a large batch.
        upstreams: Explicit upstreams. When given, ``nameservers`` is ignored.
    """

    def __init__(
        self,
        nameservers: Sequence[Sequence[str] | None] = DEFAULT_NAMESERVERS,
        *,
        timeout: float = 1.0,
        lifetime: float = 2.0,
        max_concurrency: int = 50,
        upstreams: Sequence[Upstream] | None = None,
    ) -> None:
        if max_concurrency < 1:
            msg = f"max_concurrency must be at least 1, got {max_concurrency}"
            raise ValueError(msg)
        self._upstreams: list[Upstream] = (
            list(upstreams) if upstreams is not None else _build_upstreams(nameservers, timeout, lifetime)
        )
        self._max_concurrency = max_concurrency
        self._loop: asyncio.AbstractEventLoop | None = None
        self._semaphore: asyncio.Semaphore | None = None

    @property
    def upstreams(self) -> tuple[Upstream, ...]:
        """The upstreams, in fallback order."""
        return tuple(self._upstreams)

    def _bound(self) -> asyncio.Semaphore:
        """Return the semaphore of the running loop. Make a new one when the loop changed."""
        loop = asyncio.get_running_loop()
        if self._semaphore is None or self._loop is not loop:
            self._loop = loop
            self._semaphore = asyncio.Semaphore(self._max_concurrency)
        return self._semaphore

    async def resolve(self, qname: str, rdtype: RdType) -> list[str]:
        """Query the upstreams in order until one answers. See `Resolver.resolve`."""
        async with self._bound():
            return await self._resolve(qname, rdtype)

    async def _resolve(self, qname: str, rdtype: RdType) -> list[str]:
        for index, upstream in enumerate(self._upstreams):
            try:
                answer = await upstream.resolve(qname, rdtype)
            except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer):
                records: list[str] = []
            except (dns.exception.DNSException, OSError) as e:
                logger.debug("DNS %s/%s: upstream %d failed: %r", qname, rdtype, index, e)
                continue
            else:
                records = [normalise_rdata(rdata) for rdata in answer]
            logger.debug("DNS %s/%s: upstream %d answered %d records", qname, rdtype, index, len(records))
            return records
        logger.warning("DNS %s/%s: all upstreams exhausted", qname, rdtype)
        raise DnsLookupError(qname, rdtype)


def _parse_mx(value: str) -> MxRecord:
    """Split one ``"<preference> <host>"`` record. A bare host gets preference 0."""
    preference, _, host = value.partition(" ")
    if not preference.isdigit():
        logger.debug("MX record %r has no preference; assumed 0", value)
        return MxRecord(preference=0, host=value)
    return MxRecord(preference=int(preference), host=host)


class MxLookup(NamedTuple):
    """The result of `lookup_mx`.

    Attributes:
        records: The MX records that name a host, sorted by preference, then by host.
        null_mx: ``True`` when the domain published a null MX and so accepts no mail.
    """

    records: list[MxRecord]
    null_mx: bool


async def lookup_mx(resolver: Resolver, domain: str) -> MxLookup:
    """Return the MX records of ``domain``, sorted by preference, then by host.

    A null MX (RFC 7505, ``MX 0 .``) is reported in `MxLookup.null_mx`, not in the records. A
    null MX beside hosts is dropped: the hosts still receive mail.

    Raises:
        DnsLookupError: When the lookup fails.
    """
    records = [_parse_mx(value) for value in await resolver.resolve(domain, "MX")]
    hosts = sorted((record for record in records if record.host), key=lambda record: (record.preference, record.host))
    if hosts and len(hosts) < len(records):
        logger.debug("MX %s: null MX beside %d hosts is invalid (RFC 7505 section 3); ignored", domain, len(hosts))
    return MxLookup(hosts, null_mx=bool(records) and not hosts)
