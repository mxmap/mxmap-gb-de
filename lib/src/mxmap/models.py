"""Pydantic models for evidence and classification results."""

from __future__ import annotations

import enum

from pydantic import BaseModel, ConfigDict, Field


class Provider(enum.StrEnum):
    """The cloud providers that can be in the mail path of a domain, and the two values without one.

    ``OTHER`` is an MX host that no cloud provider claims: the servers of the domain itself, a
    hoster, or a gateway. ``UNKNOWN`` means no MX host with an address.
    """

    MS365 = "ms365"
    GOOGLE = "google"
    AWS = "aws"
    OTHER = "other"
    UNKNOWN = "unknown"


class SignalKind(enum.StrEnum):
    """The kinds of evidence that the probes collect, in evidence order."""

    MX = "mx"
    SPF = "spf"
    DKIM = "dkim"
    DKIM_KEY = "dkim_key"
    AUTODISCOVER = "autodiscover"
    ASN = "asn"


class Check(enum.StrEnum):
    """The extended checks. ``TENANT`` sends one HTTPS request to Microsoft."""

    TENANT = "tenant"


class MxRecord(BaseModel):
    """One MX record of a domain.

    Attributes:
        preference: The MX preference. A lower number is preferred.
        host: The exchange host, in lower case without the trailing dot.
    """

    model_config = ConfigDict(frozen=True, extra="forbid")

    preference: int
    host: str


class Evidence(BaseModel):
    """One observation that points to a provider.

    Attributes:
        kind: The signal that made the observation.
        provider: The provider that the observation points to.
        detail: A short description for humans.
        value: The value that matched the signature of the provider: an MX host, an SPF
            ``include:`` or ``redirect=`` target, a DKIM CNAME target, a DKIM key, an
            autodiscover target, or an AS number.
    """

    model_config = ConfigDict(frozen=True, extra="forbid")

    kind: SignalKind
    provider: Provider
    detail: str
    value: str


class Network(BaseModel):
    """The network of one address of a host, from Team Cymru.

    Attributes:
        host: The host that was resolved.
        address: The IPv4 address.
        asn: The origin autonomous system of the address. ``None`` when Team Cymru names none.
        as_name: The name of that autonomous system as Team Cymru lists it, for example
            ``MICROSOFT-CORP-MSN-AS-BLOCK - Microsoft Corporation, US``. Empty when unknown.
        owner_country: The country of the owner of the address block, as a lower-case ISO
            3166-1 alpha-2 code. ``None`` when Team Cymru names none.
    """

    model_config = ConfigDict(frozen=True, extra="forbid")

    host: str
    address: str
    asn: int | None = None
    as_name: str = ""
    owner_country: str | None = None


class ClassificationResult(BaseModel):
    """The classification of one domain.

    The fields come in four groups: the verdict, the evidence, the records the probes read,
    and, from `extended` on, the extended check. No other field reads the last group.

    Attributes:
        domain: The normalised domain.
        provider: The cloud provider in the mail path. Where the mailboxes are is not
            observed: Amazon SES receives for servers anywhere, and a gateway forwards anywhere.
        hq_country: The country in which a cloud provider has its headquarters, as a
            lower-case ISO 3166-1 alpha-2 code. ``None`` for ``OTHER`` and ``UNKNOWN``.
        score: The base of the rule that matched, plus 0.02 per extra signal, in ``[0, 1]``.
        rule: The name of the rule that scored the provider: a row of the rule table for a
            cloud provider, ``other_mx`` or ``other_mx_sender`` for ``OTHER``, ``no_mx`` or
            ``mx_unresolved`` for ``UNKNOWN``.
        possible_providers: For ``OTHER``, the cloud providers that SPF names, in order of first
            sighting. A gateway at the MX hosts can forward to them, but DNS does
            not show that it does. Empty for every other provider.
        evidence: All evidence that the probes collected, in evidence order.
        mx_records: The MX records of the domain, sorted by preference, then by host. A null
            MX is not listed here, see `null_mx`.
        null_mx: ``True`` when the domain published a null MX (RFC 7505) and so accepts no mail.
        mx_networks: The networks of the MX host addresses, one row per address and origin
            autonomous system, in MX order, then by address. Empty without MX hosts.
        mx_owner_countries: The countries of `mx_networks`, as lower-case ISO 3166-1 alpha-2 codes,
            sorted, each once. Empty without MX hosts or when Team Cymru names no country. The
            owner country of a network is not the site of a data centre: Microsoft's
            AS8075 is ``us`` for a tenant in the Swiss region.
        spf_record: The SPF record of the domain. Empty when there is none.
        failed_lookups: The DNS lookups that got no answer from any upstream, as
            ``qname/rdtype``, sorted and unique. Each one was treated as empty, so the result
            can be wrong.
        extended: ``True`` when the extended check ran. Without it, every field below is
            ``None`` or empty.
        tenant_id: The GUID of the Microsoft Entra tenant that verified the domain. ``None``
            when no tenant verified the domain or when the request failed. The lookup is
            exact: a subdomain of a verified domain gives ``None``.
        tenant_region: The ``tenant_region_scope`` of that tenant, for example ``EU`` or ``NA``.
            ``None`` without a tenant or when the document names none.
        failed_checks: The extended checks whose request got no answer on any attempt. Their
            fields are ``None`` then, which is not the same as "no tenant".
    """

    model_config = ConfigDict(frozen=True, extra="forbid")

    domain: str = ""
    provider: Provider
    hq_country: str | None = None
    score: float = Field(ge=0.0, le=1.0)
    rule: str = ""
    possible_providers: list[Provider] = Field(default_factory=list)
    evidence: list[Evidence] = Field(default_factory=list)
    mx_records: list[MxRecord] = Field(default_factory=list)
    null_mx: bool = False
    mx_networks: list[Network] = Field(default_factory=list)
    mx_owner_countries: list[str] = Field(default_factory=list)
    spf_record: str = ""
    failed_lookups: list[str] = Field(default_factory=list)
    extended: bool = False
    tenant_id: str | None = None
    tenant_region: str | None = None
    failed_checks: list[Check] = Field(default_factory=list)

    @property
    def mx_hosts(self) -> list[str]:
        """The exchange hosts of `mx_records`, in the same order."""
        return [record.host for record in self.mx_records]

    @property
    def incomplete(self) -> bool:
        """``True`` when at least one DNS lookup or one request of an extended check failed."""
        return bool(self.failed_lookups or self.failed_checks)
