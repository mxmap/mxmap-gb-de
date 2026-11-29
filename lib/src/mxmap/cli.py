"""The ``mxmap`` command. It needs the ``cli`` extra."""

from __future__ import annotations

import asyncio
import logging
import sys
import time
from collections.abc import AsyncGenerator, Sequence
from typing import Annotated, Any

try:
    import cyclopts
    from cyclopts import Group, Parameter
except ImportError as e:  # pragma: no cover - only reachable without the cli extra
    msg = "mxmap: the mxmap command needs the cli extra. Install it with: pip install '.[cli]'"
    raise SystemExit(msg) from e

from rich.console import Console
from rich.live import Live

from . import __version__
from ._normalize import normalize_domain
from ._render import card, overview, summary
from .classifier import AsyncClassifier
from .models import ClassificationResult
from .resolver import DnsResolver

_SCOPE = Group("Scope", sort_key=0)
_OUTPUT = Group("Output", sort_key=1)
_NETWORK = Group("Network", sort_key=2)

app = cyclopts.App(
    name="mxmap",
    version=__version__,
    help="Find the mail provider of a domain from public DNS.",
    help_epilogue=(
        "In the table, summary says what the verdict means, hq is the country in which the mail provider "
        "has its headquarters, mx-owner holds the countries of the owners of the MX host addresses (the "
        "servers can be elsewhere), and evidence lists one line per signal and provider. The JSON output "
        "names the rule behind the verdict. A scan reads public DNS only. "
        "--extended also sends one request to Microsoft, so a scan tells Microsoft that you looked."
    ),
    default_parameter=Parameter(negative=()),
)


def _read_domains(domains: Sequence[str]) -> list[str]:
    """Return the given domains, or read them from standard input, each once and in order.

    Raises:
        SystemExit: When there are no domains and standard input is a terminal.
    """
    if domains:
        return list(dict.fromkeys(domains))
    if sys.stdin.isatty():
        raise SystemExit("mxmap: no domains given; name a domain or pipe a list into mxmap")
    lines = (line.split("#", 1)[0].strip() for line in sys.stdin)
    names = list(dict.fromkeys(line for line in lines if line))
    if not names:
        raise SystemExit("mxmap: no domains on standard input")
    return names


def _build_resolver(nameserver: Sequence[str]) -> DnsResolver:
    """Build the resolver. The given servers replace the default fallback chain."""
    if not nameserver:
        return DnsResolver()
    return DnsResolver(nameservers=[tuple(nameserver)])


def _enable_debug_log() -> None:
    """Write the debug log of mxmap to standard error."""
    handler = logging.StreamHandler()
    handler.setFormatter(logging.Formatter("%(levelname)s %(name)s: %(message)s"))
    logger = logging.getLogger("mxmap")
    logger.addHandler(handler)
    logger.setLevel(logging.DEBUG)


async def _classify_all(
    classifier: AsyncClassifier, names: Sequence[str], concurrency: int
) -> AsyncGenerator[ClassificationResult, None]:
    """Classify up to ``concurrency`` domains at the same time and yield the results in completion order."""
    semaphore = asyncio.Semaphore(concurrency)

    async def _bounded(domain: str) -> ClassificationResult:
        async with semaphore:
            return await classifier.classify(domain)

    tasks = [asyncio.create_task(_bounded(name), name=f"mxmap:{name}") for name in names]
    try:
        for future in asyncio.as_completed(tasks):
            yield await future
    finally:
        # A classification that raises leaves the rest pending. Cancel them here rather
        # than letting the loop close on live tasks.
        for task in tasks:
            task.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)


async def _run(
    names: Sequence[str],
    *,
    extended: bool,
    resolver: DnsResolver,
    concurrency: int,
    json: bool,
    console: Console,
) -> None:
    """Scan the domains and write the view that fits the output: JSON lines, a card, or a table."""
    async with AsyncClassifier(resolver=resolver, extended=extended) as classifier:
        if json:
            async for result in _classify_all(classifier, names, concurrency):
                console.print(result.model_dump_json(), soft_wrap=True, highlight=False, markup=False)
        elif len(names) == 1:
            console.print(card(await classifier.classify(names[0])))
        else:
            await _table(classifier, names, concurrency, console)


async def _table(classifier: AsyncClassifier, names: Sequence[str], concurrency: int, console: Console) -> None:
    """Render the overview: every row in input order, filled in as its scan completes.

    Rich builds the table at each screen refresh and once at the end, not per completed domain.
    """
    results: dict[str, ClassificationResult] = {}
    started = time.monotonic()

    def table() -> Any:
        done = dict(results)  # a copy: Rich calls this from its refresh thread while the scan inserts
        caption = summary(done.values(), time.monotonic() - started, extended=classifier.extended)
        return overview(names, done, extended=classifier.extended, caption=caption)

    with Live(get_renderable=table, console=console, refresh_per_second=8, vertical_overflow="ellipsis"):
        async for result in _classify_all(classifier, names, concurrency):
            results[result.domain] = result


@app.default
def classify(
    domains: Annotated[list[str] | None, Parameter(negative=())] = None,
    /,
    *,
    extended: Annotated[bool, Parameter(group=_SCOPE, alias="-x")] = False,
    json: Annotated[bool, Parameter(group=_OUTPUT)] = False,
    nameserver: Annotated[list[str] | None, Parameter(group=_NETWORK)] = None,
    concurrency: Annotated[int, Parameter(group=_NETWORK, alias="-j")] = 20,
    verbose: Annotated[bool, Parameter(alias="-v")] = False,
    console: Annotated[Console | None, Parameter(parse=False)] = None,
) -> None:
    """Find the mail provider of each domain, its score, and the countries of the mail service.

    Args:
        domains: The domains to scan. Without them, mxmap reads standard input, one per line.
        extended: Also ask Microsoft for the Entra tenant of the domain. The verdict stays the same.
        json: Write one JSON object per line, as each domain completes.
        nameserver: A DNS server to query; repeat for more than one. Replaces the default
            chain of the system resolver, Quad9, and Cloudflare.
        concurrency: The maximum number of domains scanned at the same time.
        verbose: Write the debug log of mxmap to standard error.
        console: The console to write to. Tests pass one; the command builds its own.
    """
    if verbose:
        _enable_debug_log()

    names = _read_domains(domains or ())
    resolver = _build_resolver(nameserver or ())
    try:
        # Validate every input before the first lookup, so a typo costs no query and
        # prints no partial table.
        if concurrency < 1:
            msg = f"concurrency must be at least 1, got {concurrency}"
            raise ValueError(msg)
        normalised = [normalize_domain(name) for name in names]
        asyncio.run(
            _run(
                normalised,
                extended=extended,
                resolver=resolver,
                concurrency=concurrency,
                json=json,
                console=console if console is not None else Console(),
            )
        )
    except ValueError as e:
        raise SystemExit(f"mxmap: {e}") from e


def main() -> None:
    """Run the command."""
    app()
