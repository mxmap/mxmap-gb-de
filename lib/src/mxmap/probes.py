"""Probes that collect evidence about the mail infrastructure of a domain, and the extended check.

Each probe returns `Evidence` in a fixed order: records in answer order, then providers in
signature order. The detail strings are part of the output.
"""

from __future__ import annotations

import asyncio
import logging
import re
from collections.abc import Mapping, Sequence
from itertools import chain
from typing import NamedTuple

import httpx2

from .models import Evidence, Network, Provider, SignalKind
from .resolver import RdType, Resolver
from .signatures import SIGNATURES, match_patterns

logger = logging.getLogger(__name__)

_TENANT_URL = "https://login.microsoftonline.com/{domain}/v2.0/.well-known/openid-configuration"
_TENANT_ANSWERS = frozenset({200, 400})  # 400 is "no such tenant": an answer, not a failure
_RETRY_ON = (httpx2.HTTPStatusError, httpx2.ConnectError, httpx2.TimeoutException)
_GUID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")

# RFC 7208 section 4.6.4 allows ten DNS-querying mechanisms in one evaluation.
_SPF_LOOKUP_LIMIT = 10
_SPF_MECHANISMS = frozenset({"include", "redirect", "a", "mx", "ptr", "exists"})
_SPF_QUALIFIERS = "+-~?"


def _evidence(kind: SignalKind, provider: Provider, detail: str, *, value: str) -> Evidence:
    """Build one `Evidence`."""
    return Evidence(kind=kind, provider=provider, detail=detail, value=value)


class SpfLookup(NamedTuple):
    """The SPF record of a domain and the evidence of its delegation tree."""

    record: str
    evidence: list[Evidence]


class _SpfHop(NamedTuple):
    """One SPF record and the delegation path that reached it."""

    chain: tuple[str, ...]  # the targets walked, nearest the apex first
    record: str


async def lookup_spf_raw(resolver: Resolver, domain: str) -> str:
    """Return the SPF record of ``domain``, or an empty string.

    An SPF record starts with the term ``v=spf1`` alone (RFC 7208 section 4.5): ``v=spf10`` and a
    record without spaces are not SPF. Two SPF records are a permerror and give an empty string too.
    """
    records = [txt for txt in await resolver.resolve(domain, "TXT") if txt.lower().split()[:1] == ["v=spf1"]]
    if len(records) > 1:
        logger.debug("SPF %s: %d records is a permerror (RFC 7208 section 4.5); none read", domain, len(records))
        return ""
    return records[0] if records else ""


def probe_mx(mx_hosts: Sequence[str]) -> list[Evidence]:
    """Match the MX hostnames against the provider patterns."""
    return [
        _evidence(SignalKind.MX, sig.provider, f"MX {host} matches {sig.provider.value}", value=host)
        for host in mx_hosts
        for sig in SIGNATURES
        if match_patterns(host, sig.mx_patterns)
    ]


def _spf_terms(spf_raw: str) -> list[str]:
    """Return the terms of one record that an evaluation reads, in lower case and record order.

    RFC 7208 section 4.6.4 evaluates the mechanisms from left to right and stops at ``all``.
    Section 6.1 ignores ``redirect=`` when the record has ``all``.
    """
    terms = spf_raw.lower().split()
    names = [term.lstrip(_SPF_QUALIFIERS) for term in terms]
    if "all" not in names:
        return terms
    return [term for term in terms[: names.index("all")] if not term.startswith("redirect=")]


def spf_targets(spf_raw: str) -> list[str]:
    """Return the ``include:`` and ``redirect=`` targets that authorise senders, in record order.

    An ``include:`` with the qualifier ``-``, ``~``, or ``?`` (RFC 7208 section 4.6.2) does not
    authorise the senders of the target, so it is no target.
    """
    targets: list[str] = []
    for term in _spf_terms(spf_raw):
        if term.startswith(("include:", "+include:")):
            targets.append(term.partition(":")[2])
        elif term.startswith("redirect="):
            targets.append(term.partition("=")[2])
    return targets


def _spf_lookup_count(spf_raw: str) -> int:
    """Count the DNS-querying mechanisms of one record (RFC 7208 section 4.6.4), whatever their qualifier."""
    names = (term.lstrip(_SPF_QUALIFIERS).partition(":")[0].partition("=")[0] for term in _spf_terms(spf_raw))
    return sum(1 for name in names if name in _SPF_MECHANISMS)


def _is_owned(domain: str, target: str) -> bool:
    """Return ``True`` when ``target`` is ``domain`` or a subdomain of it."""
    return target == domain or target.endswith(f".{domain}")


def extract_spf_evidence(spf_raw: str, *, chain: Sequence[str] = ()) -> list[Evidence]:
    """Match the ``include:`` and ``redirect=`` targets of one record against the providers.

    ``chain`` is the delegation path that reached ``spf_raw``, nearest the apex first. The
    detail string names the whole path.
    """
    return [
        _evidence(
            SignalKind.SPF,
            sig.provider,
            f"SPF include:{' → '.join([*chain, target])} matches {sig.provider.value}",
            value=target,
        )
        for target in spf_targets(spf_raw)
        for sig in SIGNATURES
        if match_patterns(target, sig.spf_includes)
    ]


def _next_chains(domain: str, hops: Sequence[_SpfHop], seen: set[str]) -> list[tuple[str, ...]]:
    """Return the delegation paths to walk next. Skip foreign, macro (``%``), and seen targets."""
    chains: list[tuple[str, ...]] = []
    for hop in hops:
        for target in spf_targets(hop.record):
            if target in seen or "%" in target or not _is_owned(domain, target):
                continue
            seen.add(target)
            chains.append((*hop.chain, target))
    return chains


async def probe_spf(resolver: Resolver, domain: str) -> SpfLookup:
    """Return the SPF record of ``domain`` and the evidence of its delegation tree.

    The walk follows ``include:`` and ``redirect=`` targets inside the namespace of ``domain``.
    A target of another owner is matched but not followed. Each level is read at the same time,
    and the walk stops once the levels read so far have spent the ten DNS lookups that RFC 7208
    section 4.6.4 allows.
    """
    record = await lookup_spf_raw(resolver, domain)
    evidence = extract_spf_evidence(record)
    hops = [_SpfHop((), record)]
    seen = {domain}
    budget = _SPF_LOOKUP_LIMIT
    while hops:
        budget -= sum(_spf_lookup_count(hop.record) for hop in hops)
        if budget < 0:
            break
        chains = _next_chains(domain, hops, seen)
        records = await asyncio.gather(*(lookup_spf_raw(resolver, path[-1]) for path in chains))
        hops = [_SpfHop(path, found) for path, found in zip(chains, records, strict=True) if found]
        evidence += [e for hop in hops for e in extract_spf_evidence(hop.record, chain=hop.chain)]
    return SpfLookup(record, evidence)


async def probe_dkim(resolver: Resolver, domain: str) -> list[Evidence]:
    """Query the DKIM selector CNAMEs of every provider at the same time and match the targets."""
    lookups = [(sig, f"{selector}._domainkey.{domain}") for sig in SIGNATURES for selector in sig.dkim_selectors]
    answers = await asyncio.gather(*(resolver.resolve(qname, "CNAME") for _, qname in lookups))
    return [
        _evidence(SignalKind.DKIM, sig.provider, f"DKIM {qname} CNAME → {target}", value=target)
        for (sig, qname), targets in zip(lookups, answers, strict=True)
        for target in targets
        if match_patterns(target, sig.dkim_cname_patterns)
    ]


def _dkim_key(txt: str) -> bool:
    """Return ``True`` when ``txt`` is a DKIM1 record with a key in ``p=``. An empty ``p=`` is revoked (RFC 6376)."""
    tags = {name.strip(): value.strip() for name, _, value in (part.partition("=") for part in txt.split(";"))}
    return tags.get("v", "").lower() == "dkim1" and bool(tags.get("p"))


async def probe_dkim_key(resolver: Resolver, domain: str) -> list[Evidence]:
    """Read the DKIM keys published as TXT at the provider selectors, all at the same time.

    Google Workspace publishes the key itself at ``google._domainkey``, with no CNAME. The
    record names no provider, and a mail host can publish one key under the same selector for
    all of its customers, so a key confirms a provider and never elects one.
    """
    lookups = [(sig, f"{selector}._domainkey.{domain}") for sig in SIGNATURES for selector in sig.dkim_txt_selectors]
    answers = await asyncio.gather(*(resolver.resolve(qname, "TXT") for _, qname in lookups))
    return [
        _evidence(SignalKind.DKIM_KEY, sig.provider, f"DKIM key published at {qname}", value=txt)
        for (sig, qname), records in zip(lookups, answers, strict=True)
        for txt in records
        if _dkim_key(txt)
    ]


async def probe_autodiscover(resolver: Resolver, domain: str) -> list[Evidence]:
    """Query the autodiscover CNAME and SRV records at the same time and match the targets."""
    lookups: tuple[tuple[RdType, str], ...] = (
        ("CNAME", f"autodiscover.{domain}"),
        ("SRV", f"_autodiscover._tcp.{domain}"),
    )
    answers = await asyncio.gather(*(resolver.resolve(qname, rdtype) for rdtype, qname in lookups))
    return [
        _evidence(SignalKind.AUTODISCOVER, sig.provider, f"autodiscover {rdtype} → {target}", value=target)
        for (rdtype, _), targets in zip(lookups, answers, strict=True)
        for target in targets
        for sig in SIGNATURES
        if match_patterns(target, sig.autodiscover_patterns)
    ]


async def _fetch(
    client: httpx2.AsyncClient,
    url: str,
    *,
    answers: frozenset[int],
    attempts: int,
    retry_wait: float,
    timeout: float,
) -> httpx2.Response:
    """Send a GET request without following redirects. Retry on HTTP status, connection, and timeout errors.

    A status in ``answers`` is an answer. Any other status counts as a failed attempt.
    """
    for attempt in range(1, attempts + 1):
        try:
            response = await client.get(url, timeout=timeout, follow_redirects=False)
            if response.status_code not in answers:
                response.raise_for_status()
        except _RETRY_ON as e:
            if attempt == attempts:
                raise
            logger.debug("Request %s attempt %d failed: %s", url, attempt, e)
            await asyncio.sleep(retry_wait)
        else:
            return response
    msg = f"attempts must be at least 1, got {attempts}"
    raise ValueError(msg)


class TenantLookup(NamedTuple):
    """The answer of the Microsoft tenant check."""

    tenant_id: str | None  # the tenant GUID
    region: str | None  # the ``tenant_region_scope`` of the tenant
    failed: bool = False  # ``True`` when Microsoft gave no answer on any attempt


async def probe_tenant(
    domain: str,
    *,
    client: httpx2.AsyncClient,
    attempts: int = 2,
    retry_wait: float = 1.0,
    timeout: float = 6.0,
) -> TenantLookup:
    """Read the OpenID discovery document of the domain at ``login.microsoftonline.com``.

    Microsoft answers 200 with the document when a tenant verified the domain: ``issuer``
    holds the tenant GUID and ``tenant_region_scope`` the region. It answers 400 when no
    tenant verified the domain.

    Args:
        domain: The domain.
        client: The HTTP client.
        attempts: The number of attempts on HTTP status, connection, and timeout errors.
        retry_wait: The wait between attempts, in seconds.
        timeout: The timeout of one request, in seconds.

    Returns:
        The tenant GUID and the region, or ``None`` twice. A request that fails on every
        attempt also sets ``failed`` and logs a warning.
    """
    none = TenantLookup(None, None)
    failed = TenantLookup(None, None, failed=True)
    url = _TENANT_URL.format(domain=domain)
    try:
        response = await _fetch(
            client, url, answers=_TENANT_ANSWERS, attempts=attempts, retry_wait=retry_wait, timeout=timeout
        )
    except httpx2.HTTPError as e:
        logger.warning("Tenant request for %s failed; the tenant is unknown: %r", domain, e)
        return failed
    if response.status_code != 200:
        return none
    try:
        payload = response.json()
    except ValueError:  # the endpoint answered, but not with JSON
        logger.warning("Tenant answer for %s is not JSON; the tenant is unknown", domain)
        return failed
    if not isinstance(payload, dict):
        return none
    issuer = payload.get("issuer")
    match = _GUID.search(issuer.lower()) if isinstance(issuer, str) else None
    if match is None:
        return none
    tenant_id = match.group(0)
    region = payload.get("tenant_region_scope")
    return TenantLookup(tenant_id, region if isinstance(region, str) and region else None)


class _CymruRecord(NamedTuple):
    """One parsed Team Cymru IP-to-ASN record."""

    asns: tuple[int, ...]  # the origin ASNs of the prefix; several when the prefix is multi-origin
    country_code: str  # ISO 3166-1 alpha-2 in lower case; empty when Team Cymru reports none


def _parse_cymru(txt: str) -> _CymruRecord | None:
    """Parse one ``ASN | prefix | CC | registry | allocated`` record, or return ``None``."""
    parts = txt.split("|")
    if len(parts) < 3:
        return None
    try:
        asns = tuple(int(asn) for asn in parts[0].split())
    except ValueError:
        return None
    return _CymruRecord(asns, parts[2].strip().lower()) if asns else None


async def _lookup_cymru(resolver: Resolver, ip: str) -> list[_CymruRecord]:
    """Return the Team Cymru IP-to-ASN records of one IPv4 address, in answer order."""
    reversed_ip = ".".join(reversed(ip.split(".")))
    records = await resolver.resolve(f"{reversed_ip}.origin.asn.cymru.com", "TXT")
    parsed = (_parse_cymru(txt) for txt in records)
    return [cymru for cymru in parsed if cymru is not None]


def _asn_evidence(cymru: _CymruRecord) -> list[Evidence]:
    """Match one Cymru record against the provider ASNs. Return one evidence per provider that owns one of them."""
    return [
        _evidence(SignalKind.ASN, sig.provider, f"ASN {asn} matches {sig.provider.value}", value=str(asn))
        for asn in cymru.asns
        for sig in SIGNATURES
        if asn in sig.asns
    ]


class AsnLookup(NamedTuple):
    """The provider evidence of the MX host networks, the owner countries of those networks, and the networks."""

    evidence: list[Evidence]
    owner_countries: list[str]  # lower-case ISO 3166-1 alpha-2, sorted, each once
    networks: list[Network]  # one per address and origin ASN, in MX order, then by address


async def probe_asn(resolver: Resolver, mx_hosts: Sequence[str]) -> AsnLookup:
    """Resolve the MX hosts to IPv4 addresses, look up their networks at Team Cymru, and match them.

    Each step runs for all hosts at the same time; the AS names are looked up once per ASN. An
    address that several hosts share counts once per host.
    """
    addresses = await asyncio.gather(*(resolver.resolve(host, "A") for host in mx_hosts))
    ips = [ip for host_ips in addresses for ip in host_ips]  # host order, then answer order
    records = dict(zip(ips, await asyncio.gather(*(_lookup_cymru(resolver, ip) for ip in ips)), strict=True))
    evidence: list[Evidence] = []
    for ip in ips:
        for cymru in records[ip]:
            evidence += _asn_evidence(cymru)
    countries = sorted({cymru.country_code for cymru in chain.from_iterable(records.values()) if cymru.country_code})
    hosts = [_Host(host, sorted(host_ips)) for host, host_ips in zip(mx_hosts, addresses, strict=True)]
    return AsnLookup(evidence, countries, await _networks(resolver, hosts, records))


def _parse_as_name(txt: str) -> str:
    """Read the AS name from one ``ASN | CC | registry | allocated | name`` record of Team Cymru."""
    parts = txt.split("|")
    return parts[4].strip() if len(parts) >= 5 else ""


async def _lookup_as_name(resolver: Resolver, asn: int) -> str:
    """Return the name of one autonomous system from Team Cymru, or an empty string."""
    records = await resolver.resolve(f"AS{asn}.asn.cymru.com", "TXT")
    return _parse_as_name(records[0]) if records else ""


class _Host(NamedTuple):
    """One resolved host and its sorted addresses."""

    host: str
    addresses: list[str]


async def _networks(
    resolver: Resolver, hosts: Sequence[_Host], records: Mapping[str, list[_CymruRecord]]
) -> list[Network]:
    """Build one `Network` per address and origin ASN of ``hosts``, with the AS names, once per ASN."""
    asns = sorted({asn for cymru_records in records.values() for cymru in cymru_records for asn in cymru.asns})
    names = dict(zip(asns, await asyncio.gather(*(_lookup_as_name(resolver, asn) for asn in asns)), strict=True))
    networks: list[Network] = []
    for host in hosts:
        for address in host.addresses:
            origins = {asn: cymru for cymru in records[address] for asn in cymru.asns}  # each ASN once
            rows = [
                Network(
                    host=host.host,
                    address=address,
                    asn=asn,
                    as_name=names[asn],
                    owner_country=cymru.country_code or None,
                )
                for asn, cymru in origins.items()
            ]
            networks += rows or [Network(host=host.host, address=address)]
    return networks
