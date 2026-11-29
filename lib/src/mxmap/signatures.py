"""Provider fingerprints and the pattern matcher. A new provider is a `Provider` value and a `ProviderSignature`."""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass
from fnmatch import fnmatchcase
from typing import Final

from .models import Provider


@dataclass(frozen=True)
class ProviderSignature:
    """The DNS and ASN fingerprints of one provider.

    Every pattern is a lower-case glob that must cover the whole host name: ``*`` stands for
    any text, and ``*.mail.protection.outlook.com`` matches no host that only embeds that name.

    Attributes:
        provider: The provider that the fingerprints identify.
        hq_country: The country in which the provider has its headquarters, as a lower-case
            ISO 3166-1 alpha-2 code.
        mx_patterns: Globs of MX hostnames.
        spf_includes: Globs of SPF ``include:`` and ``redirect=`` targets.
        dkim_selectors: DKIM selectors. The probe queries ``<selector>._domainkey.<domain>``.
        dkim_cname_patterns: Globs of the CNAME targets of the DKIM selectors.
        dkim_txt_selectors: Selectors that hold the DKIM key itself as a TXT record.
        autodiscover_patterns: Globs of autodiscover CNAME and SRV targets.
        asns: The autonomous system numbers of the provider.
    """

    provider: Provider
    hq_country: str
    mx_patterns: tuple[str, ...] = ()
    spf_includes: tuple[str, ...] = ()
    dkim_selectors: tuple[str, ...] = ()
    dkim_cname_patterns: tuple[str, ...] = ()
    dkim_txt_selectors: tuple[str, ...] = ()
    autodiscover_patterns: tuple[str, ...] = ()
    asns: tuple[int, ...] = ()


SIGNATURES: Final[tuple[ProviderSignature, ...]] = (
    ProviderSignature(
        provider=Provider.MS365,
        hq_country="us",
        mx_patterns=(
            "*.mail.protection.outlook.com",
            "*.mx.microsoft",
            "*.mail.protection.outlook.de",
            "*.mail.eo.outlook.com",
        ),
        spf_includes=("spf.protection.outlook.com",),
        dkim_selectors=("selector1", "selector2"),
        # <tenant>.onmicrosoft.com, or <tenant>.<x>-v1.dkim.mail.microsoft
        dkim_cname_patterns=("*.onmicrosoft.com", "*.dkim.mail.microsoft"),
        autodiscover_patterns=("*.outlook.com",),
        asns=(8075,),
    ),
    ProviderSignature(
        provider=Provider.GOOGLE,
        hq_country="us",
        mx_patterns=("aspmx.l.google.com", "*.aspmx.l.google.com", "*.googlemail.com", "smtp.google.com"),
        spf_includes=("_spf.google.com",),
        dkim_selectors=("google", "google2048"),
        dkim_cname_patterns=("*domainkey.google.com",),
        dkim_txt_selectors=("google",),
        autodiscover_patterns=("*.google.com",),
        asns=(15169, 396982),
    ),
    ProviderSignature(
        provider=Provider.AWS,
        hq_country="us",
        # SES receives mail on inbound-smtp.<region>.amazonaws.com, for WorkMail too; WorkMail
        # shows in the autodiscover CNAME. Every EC2 host name also ends in amazonaws.com, and
        # such a host is a mail server of its owner, not SES. SES signs with Easy DKIM at random
        # per-identity selectors, so AWS has no DKIM signal.
        mx_patterns=("inbound-smtp.*.amazonaws.com",),
        spf_includes=("amazonses.com",),
        autodiscover_patterns=("*.awsapps.com",),
        asns=(16509, 14618),
    ),
)
"""The known cloud providers, in match order."""


def match_patterns(value: str, patterns: Sequence[str]) -> bool:
    """Return ``True`` when ``value`` matches any of the lower-case globs, case-insensitively."""
    return any(fnmatchcase(value.lower(), pattern) for pattern in patterns)
