"""Record a golden cassette for one domain.

Run ``uv run python -m scripts.record_cassette DOMAIN --invariant PROVIDER --basis TEXT``. The
script classifies the domain on the real network with the extended check, replays the recording
through the test fakes, and writes ``tests/golden/cassettes/DOMAIN.json``. The golden tests
replay it.
"""

from __future__ import annotations

import argparse
import asyncio
import datetime
import json
from collections.abc import Sequence
from pathlib import Path
from typing import Any

import httpx2

from mxmap import AsyncClassifier
from mxmap.resolver import DnsResolver, RdType, Resolver
from tests.fakes import replay

CASSETTE_DIR = Path(__file__).resolve().parents[1] / "tests" / "golden" / "cassettes"


class RecordingResolver:
    """Pass-through resolver that records every answer, including empty ones.

    A failed lookup raises `DnsLookupError` through and is not recorded.
    """

    def __init__(self, inner: Resolver) -> None:
        self._inner = inner
        self.records: dict[str, list[str]] = {}

    async def resolve(self, qname: str, rdtype: RdType) -> list[str]:
        """Resolve through the inner resolver and record the answer."""
        records = await self._inner.resolve(qname, rdtype)
        self.records[f"{qname}|{rdtype}"] = records
        return records


async def record(
    domain: str,
    invariant: str,
    basis: str,
    *,
    detected: bool,
    nameservers: Sequence[str] = (),
) -> dict[str, Any]:
    """Classify ``domain`` live and return the cassette dictionary."""
    resolver = RecordingResolver(DnsResolver(nameservers=[tuple(nameservers)]) if nameservers else DnsResolver())
    http: dict[str, dict[str, Any]] = {}

    async def on_response(response: httpx2.Response) -> None:
        await response.aread()
        http["tenant"] = {"status": response.status_code, "json": response.json()}

    async with httpx2.AsyncClient(event_hooks={"response": [on_response]}) as client:
        classifier = AsyncClassifier(resolver=resolver, extended=True, http_client=client)
        live = await classifier.classify(domain)

    if live.incomplete:
        failed = [*live.failed_lookups, *live.failed_checks]
        msg = f"these lookups and checks failed: {', '.join(failed)}; run the script again"
        raise SystemExit(msg)
    cassette: dict[str, Any] = {
        "domain": live.domain,
        "recorded_at": datetime.datetime.now(datetime.UTC).isoformat(timespec="seconds"),
        "invariant": {"provider": invariant, "basis": basis, "detected": detected},
        "dns": resolver.records,
        "http": http,
    }
    replayed, fake = await replay(cassette)
    if replayed.model_dump(mode="json") != live.model_dump(mode="json"):
        msg = f"replay differs from the live result:\nlive:   {live!r}\nreplay: {replayed!r}"
        raise SystemExit(msg)
    if fake.unused_keys():
        msg = f"replay did not use these recorded queries: {sorted(fake.unused_keys())}"
        raise SystemExit(msg)
    if detected and replayed.provider.value != invariant:
        msg = f"expected provider {invariant!r}, got {replayed.provider.value!r}; adjust --invariant"
        raise SystemExit(msg)
    if not detected and replayed.provider.value == invariant:
        msg = f"mxmap reaches {invariant!r} after all; drop --not-detected"
        raise SystemExit(msg)
    cassette["expected"] = replayed.model_dump(mode="json")
    return cassette


async def refresh(cassette: dict[str, Any]) -> dict[str, Any]:
    """Replay a recorded cassette and return it with a new ``expected`` result."""
    replayed, fake = await replay(cassette)
    if fake.unused_keys():
        unused = sorted(fake.unused_keys())
        msg = f"{cassette['domain']}: replay did not use these recorded queries: {unused}; re-record it"
        raise SystemExit(msg)
    cassette["expected"] = replayed.model_dump(mode="json")
    return cassette


def main() -> None:
    """Parse the command line and write the cassette."""
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("domain", nargs="?")
    parser.add_argument("--refresh", action="store_true", help="replay every cassette and rewrite its expected result")
    parser.add_argument("--invariant", help="the provider that a person read from the records")
    parser.add_argument("--basis", help="the records that show the provider")
    parser.add_argument("--not-detected", action="store_true", help="mxmap cannot reach the invariant today")
    parser.add_argument("--nameserver", action="append", default=[], help="a DNS server to query instead of the chain")
    parser.add_argument("--out", type=Path, default=CASSETTE_DIR, help="output directory")
    args = parser.parse_args()

    if args.refresh:
        for path in sorted(args.out.glob("*.json")):
            cassette = asyncio.run(refresh(json.loads(path.read_text(encoding="utf-8"))))
            path.write_text(json.dumps(cassette, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
        return
    if not (args.domain and args.invariant and args.basis):
        parser.error("a recording needs DOMAIN, --invariant, and --basis")
    cassette = asyncio.run(
        record(
            args.domain,
            args.invariant,
            args.basis,
            detected=not args.not_detected,
            nameservers=args.nameserver,
        )
    )
    args.out.mkdir(parents=True, exist_ok=True)
    path = args.out / f"{cassette['domain']}.json"
    path.write_text(json.dumps(cassette, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    expected = cassette["expected"]
    summary = (
        f"{expected['provider']} {expected['score']:.2f} {expected['rule']}"
        f" hq={expected['hq_country'] or '-'} mx={expected['mx_owner_countries']}"
        f" tenant={expected['tenant_region'] or '-'}"
    )
    print(f"{path}: {summary} ({len(cassette['dns'])} queries)")


if __name__ == "__main__":
    main()
