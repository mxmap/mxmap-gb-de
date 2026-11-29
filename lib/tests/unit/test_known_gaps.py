"""Known limitations, as strict xfail tests.

Each test states the behaviour that a fix must give. When a fix lands, the test passes, pytest
reports the unexpected pass as a failure, and the marker is removed with the fix.
"""

import pytest

from mxmap import Provider, SignalKind
from mxmap.probes import probe_asn
from tests.fakes import FakeResolver

gap = pytest.mark.xfail(strict=True, raises=AssertionError)


@gap
async def test_ipv6_only_mx_host_gets_asn_evidence() -> None:
    """The ASN probe resolves A records only. An MX host with only AAAA gives no evidence."""
    nibbles = ".".join(reversed("20010db8000000000000000000000001"))
    resolver = FakeResolver(
        {
            "mx.example|AAAA": ["2001:db8::1"],
            f"{nibbles}.origin6.asn.cymru.com|TXT": ["15169 | 2001:db8::/32 | US | arin | 2005-03-14"],
        }
    )
    lookup = await probe_asn(resolver, ["mx.example"])
    assert [(e.kind, e.provider) for e in lookup.evidence] == [(SignalKind.ASN, Provider.GOOGLE)]
