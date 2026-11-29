"""Aggregate probe evidence into a provider, a score, and the countries of the provider and the MX hosts.

1. Group the evidence by provider. Each signal kind counts once per provider.
2. Without an MX host that has an address, the provider is UNKNOWN, whatever the evidence says:
   `no_mx` without MX records, `mx_unresolved` when no MX host resolves.
3. Among the cloud providers with an operator signal (MX, DKIM, AUTODISCOVER), a provider with
   its own MX hosts wins; among the rest, the highest sum of the primary weights. A tie goes to
   the provider that appeared first. The rule table scores the winner: the first matching row,
   plus 0.02 per extra signal.
4. Without one, the provider is OTHER: `other_mx_sender` when SPF names a cloud provider,
   `other_mx` when not.
5. Add `hq_country`, the headquarters country of a cloud provider, from its signature.
6. For OTHER, add `possible_providers`: the cloud providers that SPF names.

SPF scores and breaks ties, but it elects nobody: it names a sender, and Teams or SharePoint
can send for a domain whose mailboxes are elsewhere. Beside MX hosts that no cloud provider
claims, the provider that DKIM or autodiscover names wins, and the ``*_other_mx`` rows of the
rule table score it.

With ``extended=True``, the tenant check runs beside the probes and fills its own fields of
the result. It changes no other field.
"""

from __future__ import annotations

import asyncio
import contextlib
import logging
from collections import defaultdict
from collections.abc import AsyncIterator, Awaitable, Callable, Mapping, Sequence
from functools import partial
from itertools import chain
from types import MappingProxyType
from typing import Final, NamedTuple, Self

import httpx2

from ._normalize import normalize_domain
from .models import Check, ClassificationResult, Evidence, MxRecord, Network, Provider, SignalKind
from .probes import (
    TenantLookup,
    probe_asn,
    probe_autodiscover,
    probe_dkim,
    probe_dkim_key,
    probe_mx,
    probe_spf,
    probe_tenant,
)
from .resolver import DnsLookupError, DnsResolver, RdType, Resolver, lookup_mx
from .signatures import SIGNATURES

logger = logging.getLogger(__name__)

# The primary signals and their weights, in summation order. A fixed order keeps float sums,
# and so nominal ties, the same from run to run.
_PRIMARY_WEIGHTS: Final[Mapping[SignalKind, float]] = MappingProxyType(
    {SignalKind.MX: 0.20, SignalKind.SPF: 0.20, SignalKind.DKIM: 0.15, SignalKind.AUTODISCOVER: 0.08}
)

# The primary signals that prove a provider operates the mail service. SPF is the one that
# proves only that it may send, so SPF alone elects nobody.
_OPERATOR_KINDS: Final[frozenset[SignalKind]] = frozenset({SignalKind.MX, SignalKind.DKIM, SignalKind.AUTODISCOVER})

# The signals that take part in rule matching. All other signals only add the boost.
_RULE_KINDS = frozenset({SignalKind.MX, SignalKind.SPF, SignalKind.DKIM})

# The boost per signal beyond the ones the matched rule requires.
_BOOST_PER_SIGNAL = 0.02

# The score of OTHER: MX hosts that no cloud provider claims. It leaves room for a cloud
# provider that a DKIM CNAME or an autodiscover record would have named.
_OTHER_SCORE = 0.80

# The score of OTHER when SPF names a cloud provider. A gateway at the MX hosts can forward to
# that provider, and DNS does not show whether it does.
_OTHER_SENDER_SCORE = 0.60

# A cloud provider is a provider with a signature, and the signature names its headquarters country.
_CLOUD: Final[frozenset[Provider]] = frozenset(sig.provider for sig in SIGNATURES)
_HQ: Final[Mapping[Provider, str]] = MappingProxyType({sig.provider: sig.hq_country for sig in SIGNATURES})

# The evidence order: by signal kind, then as each probe answered.
_KIND_ORDER: Final[Mapping[SignalKind, int]] = MappingProxyType({kind: i for i, kind in enumerate(SignalKind)})


class _Rule(NamedTuple):
    """One row of the rule table. It matches when ``signals <= present``."""

    name: str
    signals: frozenset[SignalKind]  # the required signal kinds
    base: float  # the score before the boost


class _Verdict(NamedTuple):
    """The outcome of steps 1 to 4."""

    provider: Provider
    score: float
    rule: str


_S = SignalKind  # a short alias for the table

# The ``*_other_mx`` rows match a winner without MX hosts of its own: the MX hosts are ones that
# no cloud provider claims.
# fmt: off
_PROVIDER_RULES: tuple[_Rule, ...] = (
    # rule name               signals                       base
    _Rule("mx_spf",            frozenset({_S.MX, _S.SPF}),   0.90),  # the provider's own MX hosts, and SPF
    _Rule("mx_only",           frozenset({_S.MX}),           0.80),  # the provider's own MX hosts
    _Rule("spf_other_mx",      frozenset({_S.SPF}),          0.70),  # SPF, and DKIM or autodiscover
    _Rule("dkim_other_mx",     frozenset({_S.DKIM}),         0.65),  # DKIM alone
    _Rule("autodiscover_only", frozenset(),                  0.40),  # autodiscover alone
)
# fmt: on


def _signals_by_provider(evidence: Sequence[Evidence]) -> dict[Provider, set[SignalKind]]:
    """Group the signal kinds by provider, in order of first sighting (step 1)."""
    signals_by_provider: dict[Provider, set[SignalKind]] = defaultdict(set)
    for item in evidence:
        signals_by_provider[item.provider].add(item.kind)
    return dict(signals_by_provider)


def _senders(signals_by_provider: Mapping[Provider, set[SignalKind]]) -> list[Provider]:
    """The cloud providers that SPF names, in order of first sighting."""
    return [p for p, kinds in signals_by_provider.items() if p in _CLOUD and SignalKind.SPF in kinds]


def _primary_score(signals: set[SignalKind]) -> float:
    """Sum the primary weights of ``signals``, in the fixed order of `_PRIMARY_WEIGHTS`."""
    return sum(weight for kind, weight in _PRIMARY_WEIGHTS.items() if kind in signals)


def _score(signals: set[SignalKind]) -> tuple[float, str]:
    """Score a provider with the first rule whose required signals are all present, plus the boost.

    Only MX, SPF, and DKIM take part in the match. The last row requires nothing.
    """
    present = signals & _RULE_KINDS
    rule = next(rule for rule in _PROVIDER_RULES if rule.signals <= present)
    extra_signals = len(signals - rule.signals)
    return rule.base + extra_signals * _BOOST_PER_SIGNAL, rule.name


def _decide(
    signals_by_provider: Mapping[Provider, set[SignalKind]],
    mx_records: Sequence[MxRecord],
    mx_networks: Sequence[Network],
) -> _Verdict:
    """Elect the provider and score it (steps 2 to 4).

    ``mx_records`` is empty without MX records or with a null MX. ``mx_networks`` is empty
    when no MX host resolved to an address.
    """
    if not mx_records:
        return _Verdict(Provider.UNKNOWN, 0.0, "no_mx")
    if not mx_networks:
        return _Verdict(Provider.UNKNOWN, 0.0, "mx_unresolved")
    candidates = [p for p, kinds in signals_by_provider.items() if p in _CLOUD and kinds & _OPERATOR_KINDS]
    if candidates:

        def rank(provider: Provider) -> tuple[bool, float]:
            signals = signals_by_provider[provider]
            return SignalKind.MX in signals, _primary_score(signals)

        winner = max(candidates, key=rank)
        return _Verdict(winner, *_score(signals_by_provider[winner]))
    if _senders(signals_by_provider):
        return _Verdict(Provider.OTHER, _OTHER_SENDER_SCORE, "other_mx_sender")
    return _Verdict(Provider.OTHER, _OTHER_SCORE, "other_mx")


def _aggregate(
    evidence: Sequence[Evidence],
    *,
    mx_records: Sequence[MxRecord] | None = None,
    mx_owner_countries: Sequence[str] = (),
    null_mx: bool = False,
    spf_record: str = "",
    domain: str = "",
    failed_lookups: Sequence[str] = (),
    mx_networks: Sequence[Network] = (),
    tenant: TenantLookup | None = None,
) -> ClassificationResult:
    """Aggregate evidence into a `ClassificationResult` (steps 1 to 6).

    ``null_mx``, ``spf_record``, ``failed_lookups``, and ``tenant`` are stored on the result and
    take no part in the aggregation. ``tenant`` is ``None`` when the extended check did not run.
    """
    records = list(mx_records or [])
    networks = list(mx_networks)
    signals_by_provider = _signals_by_provider(evidence)
    verdict = _decide(signals_by_provider, records, networks)
    found = tenant if tenant is not None else TenantLookup(None, None)
    return ClassificationResult(
        provider=verdict.provider,
        score=verdict.score,
        rule=verdict.rule,
        possible_providers=_senders(signals_by_provider) if verdict.provider is Provider.OTHER else [],
        evidence=list(evidence),
        mx_records=records,
        mx_owner_countries=list(mx_owner_countries),
        null_mx=null_mx,
        spf_record=spf_record,
        domain=domain,
        failed_lookups=list(failed_lookups),
        hq_country=_HQ.get(verdict.provider),
        mx_networks=networks,
        extended=tenant is not None,
        tenant_id=found.tenant_id,
        tenant_region=found.region,
        failed_checks=[Check.TENANT] if found.failed else [],
    )


class _LookupScope:
    """The DNS lookups of one classification.

    The scope resolves each ``(qname, rdtype)`` pair once and shares it. A failed lookup gives
    ``[]`` and is listed in `failed_lookups`. Leaving the scope cancels the lookups that still run.
    """

    def __init__(self, inner: Resolver) -> None:
        self._inner = inner
        self._lookups: dict[tuple[str, RdType], asyncio.Task[list[str]]] = {}
        self._failed: set[str] = set()

    async def __aenter__(self) -> Self:
        return self

    async def __aexit__(self, *exc_info: object) -> None:
        pending = [task for task in self._lookups.values() if not task.done()]
        for task in pending:
            task.cancel()
        await asyncio.gather(*pending, return_exceptions=True)

    @property
    def failed_lookups(self) -> list[str]:
        """The failed lookups as ``qname/rdtype``, sorted and unique."""
        return sorted(self._failed)

    async def resolve(self, qname: str, rdtype: RdType) -> list[str]:
        """Return the records of ``qname``. Start the lookup on first use, then share it."""
        key = (qname, rdtype)
        if key not in self._lookups:
            name = f"mxmap:dns:{qname}/{rdtype}"
            self._lookups[key] = asyncio.create_task(self._lookup(qname, rdtype), name=name)
        # The scope owns the task. A cancelled caller must not cancel the lookup for the others.
        return list(await asyncio.shield(self._lookups[key]))

    async def _lookup(self, qname: str, rdtype: RdType) -> list[str]:
        try:
            return await self._inner.resolve(qname, rdtype)
        except DnsLookupError:
            self._failed.add(f"{qname}/{rdtype}")
            return []


_Probe = Callable[[], Awaitable[list[Evidence]]]


class AsyncClassifier:
    """Classify domains with a fixed resolver.

    Use ``async with`` to share one HTTP client across extended calls; outside a context, an
    extended `classify` opens a temporary HTTP client per call.

    Args:
        resolver: The DNS resolver. Default: a `DnsResolver` with the default fallback chain.
        extended: Also run the extended check, which sends one request to Microsoft.
        http_client: The HTTP client of the extended check. mxmap never closes it.
    """

    def __init__(
        self,
        *,
        resolver: Resolver | None = None,
        extended: bool = False,
        http_client: httpx2.AsyncClient | None = None,
    ) -> None:
        self._resolver: Resolver = resolver if resolver is not None else DnsResolver()
        self._extended = extended
        self._http_client = http_client
        self._owned_client: httpx2.AsyncClient | None = None

    @property
    def resolver(self) -> Resolver:
        """The DNS resolver."""
        return self._resolver

    @property
    def extended(self) -> bool:
        """``True`` when the extended check runs."""
        return self._extended

    async def __aenter__(self) -> Self:
        if self._extended and self._http_client is None and self._owned_client is None:
            self._owned_client = httpx2.AsyncClient()
        return self

    async def __aexit__(self, *exc_info: object) -> None:
        if self._owned_client is not None:
            client, self._owned_client = self._owned_client, None
            await client.aclose()

    @contextlib.asynccontextmanager
    async def _client_scope(self) -> AsyncIterator[httpx2.AsyncClient]:
        if self._http_client is not None:
            yield self._http_client
        elif self._owned_client is not None:
            yield self._owned_client
        else:
            async with httpx2.AsyncClient() as client:
                yield client

    async def classify(self, domain: str) -> ClassificationResult:
        """Classify one domain.

        Args:
            domain: The domain name. It is stripped, lower-cased, and one trailing dot is removed.

        Returns:
            The classification. A failed lookup is listed in ``failed_lookups``.

        Raises:
            ValueError: When ``domain`` is invalid.
        """
        name = normalize_domain(domain)
        if not self._extended:
            return await self._classify(name, None)
        async with self._client_scope() as client:
            return await self._classify(name, client)

    @staticmethod
    def _probes(resolver: Resolver, domain: str) -> list[_Probe]:
        """Return the probes that give evidence alone. SPF and ASN run apart."""
        return [
            partial(probe_dkim, resolver, domain),
            partial(probe_dkim_key, resolver, domain),
            partial(probe_autodiscover, resolver, domain),
        ]

    @staticmethod
    async def _observe(domain: str, client: httpx2.AsyncClient | None) -> TenantLookup | None:
        """Run the extended check. ``None`` without a client: the run is not extended."""
        return None if client is None else await probe_tenant(domain, client=client)

    async def _classify(self, domain: str, client: httpx2.AsyncClient | None) -> ClassificationResult:
        async with _LookupScope(self._resolver) as resolver:
            # The MX records come first. The MX and ASN probes depend on them.
            mx_records, null_mx = await lookup_mx(resolver, domain)
            mx_hosts = [record.host for record in mx_records]

            # The SPF walk, the ASN probe, the other probes, and the extended check run at the
            # same time. The scope resolves each record once for all of them.
            probes = self._probes(resolver, domain)
            spf, asn, probe_results, tenant = await asyncio.gather(
                probe_spf(resolver, domain),
                probe_asn(resolver, mx_hosts),
                asyncio.gather(*(run() for run in probes)),
                self._observe(domain, client),
            )

        if not spf.record:
            logger.debug("classify(%s): no SPF record", domain)

        evidence = [*probe_mx(mx_hosts), *spf.evidence, *asn.evidence]
        evidence += chain.from_iterable(probe_results)
        evidence.sort(key=lambda item: _KIND_ORDER[item.kind])  # stable: each probe's order survives
        result = _aggregate(
            evidence,
            mx_records=mx_records,
            mx_owner_countries=asn.owner_countries,
            null_mx=null_mx,
            spf_record=spf.record,
            domain=domain,
            failed_lookups=resolver.failed_lookups,
            mx_networks=asn.networks,
            tenant=tenant,
        )
        logger.debug(
            "classify(%s): provider=%s score=%.2f rule=%s mx_owner_countries=%s signals=%d failed_lookups=%d",
            domain,
            result.provider.value,
            result.score,
            result.rule,
            ",".join(result.mx_owner_countries) or "-",
            len(result.evidence),
            len(result.failed_lookups) + len(result.failed_checks),
        )
        return result
