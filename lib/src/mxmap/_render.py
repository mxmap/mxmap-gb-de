"""Terminal views of a `ClassificationResult`: the card and the overview table.

The module needs ``rich``, which the ``cli`` extra brings in through ``cyclopts``.
"""

from __future__ import annotations

from collections.abc import Iterable, Mapping, Sequence

from rich import box
from rich.console import Group, JustifyMethod, RenderableType
from rich.padding import Padding
from rich.table import Table
from rich.text import Text

from .models import Check, ClassificationResult, Network, Provider, SignalKind

PROVIDER_STYLES: Mapping[Provider, str] = {
    Provider.MS365: "bold blue",
    Provider.GOOGLE: "bold red",
    Provider.AWS: "bold yellow",
    Provider.OTHER: "bold green",
    Provider.UNKNOWN: "dim",
}
"""The style of the provider cell, one per provider."""

PROVIDER_NAMES: Mapping[Provider, str] = {
    Provider.MS365: "MS365",
    Provider.GOOGLE: "Google",
    Provider.AWS: "AWS SES",
}
"""The short product name of each cloud provider."""

SUMMARIES: Mapping[str, str] = {
    "mx_spf": "MX at {provider}",
    "mx_only": "MX at {provider}",
    "spf_other_mx": "{provider} via {mx}",
    "dkim_other_mx": "{provider} via {mx}",
    "autodiscover_only": "{provider} via {mx}",
    "other_mx_sender": "maybe {possible} via {mx}",
    "other_mx": "MX at {mx}",
    "no_mx": "no MX records",
    "mx_unresolved": "MX without address",
}
"""What each rule means, in words. ``{provider}`` is the verdict, ``{possible}`` the possible providers,
and ``{mx}`` the site of the first MX host, see `mx_site`."""

# The generic second levels under which a site has three labels, as in ``co.uk`` or ``gv.at``.
_SECOND_LEVELS = frozenset({"ac", "co", "com", "edu", "gov", "gv", "net", "or", "org"})

_PENDING = "…"
_NONE = "-"

# The columns of the overview after ``domain``: header, least width, and whether the column
# shows only in an extended run. The ``evidence`` column comes last. Only ``summary`` and
# ``evidence`` wrap.
_COLUMNS: tuple[tuple[str, int, bool], ...] = (
    ("mail", 7, False),
    ("score", 5, False),
    ("summary", 7, False),
    ("hq", 2, False),
    ("mx-owner", 8, False),
    ("tenant", 6, True),
)
_MAX_SUMMARY_WIDTH = 24  # a longer summary wraps inside its column
_MIN_SUMMARY_WIDTH = 11  # "MX at MS365" on one line


def _provider(result: ClassificationResult) -> Text:
    return Text(result.provider.value, style=PROVIDER_STYLES[result.provider])


def _site(host: str) -> str:
    """The registered domain of a host, as a guess without the public suffix list.

    ``mx01.hornetsecurity.com`` gives ``hornetsecurity.com``, ``mx.wien.gv.at`` gives ``wien.gv.at``.
    """
    labels = host.split(".")
    size = 3 if len(labels) > 2 and labels[-2] in _SECOND_LEVELS else 2
    return ".".join(labels[-size:])


def mx_site(result: ClassificationResult) -> str:
    """The site of the first MX host, or ``own servers`` when it is the site of the domain itself."""
    if not result.mx_records:
        return ""
    site = _site(result.mx_records[0].host)
    return "own servers" if site == _site(result.domain) else site


def verdict_summary(result: ClassificationResult) -> str:
    """The verdict in words, from `SUMMARIES`. A rule without a summary gives the rule name."""
    if result.null_mx:
        return "null MX: no mail"
    template = SUMMARIES.get(result.rule)
    if template is None:
        return result.rule or _NONE
    possible = " or ".join(PROVIDER_NAMES[p] for p in result.possible_providers)
    return template.format(provider=PROVIDER_NAMES.get(result.provider, ""), possible=possible, mx=mx_site(result))


def _cell(result: ClassificationResult, header: str) -> RenderableType:
    """The cell of one overview column."""
    match header:
        case "mail":
            return _provider(result)
        case "score":
            return f"{result.score:.2f}"
        case "summary":
            return verdict_summary(result)
        case "hq":
            return result.hq_country or _NONE
        case "mx-owner":
            return ",".join(result.mx_owner_countries) or _NONE
        case _:
            if result.tenant_id is None:
                return "?" if Check.TENANT in result.failed_checks else _NONE
            return result.tenant_region or "?"


def columns(names: Sequence[str], results: Iterable[ClassificationResult], *, extended: bool) -> list[tuple[str, int]]:
    """The overview columns with their widths: the longest name or cell so far, never under the least width.

    ``summary`` is never wider than `_MAX_SUMMARY_WIDTH`.
    """
    done = list(results)
    layout = [("domain", max([len("domain"), *(len(name) for name in names)]))]
    for header, least, extended_only in _COLUMNS:
        if extended or not extended_only:
            width = max([least, *(len(str(_cell(result, header))) for result in done)])
            layout.append((header, min(width, _MAX_SUMMARY_WIDTH) if header == "summary" else width))
    return layout


def overview(
    names: Sequence[str],
    results: Mapping[str, ClassificationResult],
    *,
    extended: bool,
    caption: str = "",
) -> RenderableType:
    """The overview table: one row per domain in ``names``, in that order, with a line between the rows.

    The evidence of a domain takes one line per signal and provider, so a row is as high as its
    evidence. A pending domain shows an ellipsis.
    """
    table = Table(box=box.ROUNDED, header_style="bold", border_style="dim", padding=(0, 1), show_lines=True)
    layout = columns(names, results.values(), extended=extended)
    for column, column_width in layout:
        justify: JustifyMethod = "right" if column == "score" else "left"
        if column == "summary":  # no fixed width: it wraps at a space in a narrow console, never inside a word
            words = [len(word) for result in results.values() for word in verdict_summary(result).split()]
            least = min(max([_MIN_SUMMARY_WIDTH, *words]), column_width)
            table.add_column(column, min_width=least, max_width=column_width, overflow="fold")
            continue
        table.add_column(column, width=column_width, no_wrap=True, overflow="ellipsis", justify=justify)
    table.add_column("evidence", overflow="fold")  # takes the rest of the width; a long detail wraps
    for name in names:
        result = results.get(name)
        if result is None:
            table.add_row(name, _PENDING)
            continue
        cells = [_cell(result, column) for column, _ in layout[1:]]
        cells = [Text(cell) if isinstance(cell, str) else cell for cell in cells]
        style = "dim" if result.incomplete else ""
        table.add_row(name, *cells, _evidence_lines(result), style=style)
    return Group(table, Text(caption, style="dim")) if caption else table


def summary(results: Iterable[ClassificationResult], elapsed: float, *, extended: bool) -> str:
    """One line of counts for the caption: domains, providers, tenants of an extended run, the time."""
    done = list(results)
    parts = [f"{len(done)} domain{'s' if len(done) != 1 else ''}"]
    for provider in Provider:
        count = sum(1 for result in done if result.provider is provider)
        if count:
            parts.append(f"{provider.value} {count}")
    if extended:
        parts.append(f"tenant {sum(1 for result in done if result.tenant_id)}")
    incomplete = sum(1 for result in done if result.incomplete)
    if incomplete:
        parts.append(f"incomplete {incomplete}")
    parts.append(f"{elapsed:.1f} s")
    return " · ".join(parts)


def organisation(as_name: str) -> str:
    """The organisation behind a Team Cymru AS name, without the AS handle and the country.

    ``SWISSCOM - Swisscom (Schweiz) AG, CH`` gives ``Swisscom (Schweiz) AG``.
    """
    return as_name.split(" - ", 1)[-1].rsplit(",", 1)[0].strip()


_MAX_NETWORK_WIDTH = 44  # a longer network name wraps inside its column


def _network_lines(networks: Sequence[Network]) -> RenderableType:
    """Each host on a line of its own, then one line per address with its autonomous systems and owner countries."""
    systems: dict[str, dict[str, dict[str, list[str]]]] = {}  # host, address, organisation: its AS numbers
    countries: dict[tuple[str, str], list[str]] = {}
    for network in networks:
        numbers = systems.setdefault(network.host, {}).setdefault(network.address, {})
        numbers.setdefault(organisation(network.as_name), [])
        if network.asn is not None:
            numbers[organisation(network.as_name)].append(f"AS{network.asn}")
        found = countries.setdefault((network.host, network.address), [])
        if network.owner_country and network.owner_country not in found:
            found.append(network.owner_country)
    names = {
        (host, address): ", ".join(
            f"{'/'.join(asns)} {name}".strip() or "network unknown" for name, asns in found.items()
        )
        for host, addresses in systems.items()
        for address, found in addresses.items()
    }
    address_width = max(len(address) for _, address in names)
    name_width = min(_MAX_NETWORK_WIDTH, max(len(name) for name in names.values()))
    parts: list[RenderableType] = []
    for host, addresses in systems.items():
        grid = Table.grid(padding=(0, 2))
        grid.add_column(width=address_width, no_wrap=True, style="dim")
        grid.add_column(width=name_width)
        grid.add_column(no_wrap=True)
        for address in addresses:
            owner = ", ".join(countries[host, address])
            grid.add_row(address, names[host, address], f"owner {owner}" if owner else "")
        parts += [Text(host), Padding(grid, (0, 0, 0, 2))]
    return Group(*parts)


def _mail_lines(result: ClassificationResult) -> RenderableType:
    """The mail row: the provider, its summary, and the country of its headquarters, then the score and the rule."""
    hq = f" · hq {result.hq_country}" if result.hq_country else ""
    verdict = Text.assemble(_provider(result), f" · {verdict_summary(result)}{hq}")
    return Group(verdict, Text(f"score {result.score:.2f} · rule {result.rule}", style="dim"))


def _mx_lines(result: ClassificationResult) -> RenderableType:
    """The mx row: the networks of the MX hosts, or the hosts alone when no address resolved."""
    if result.null_mx:
        return Text("null MX: the domain accepts no mail")
    if result.mx_networks:
        return _network_lines(result.mx_networks)
    return Text("\n".join(result.mx_hosts) or _NONE)


def _evidence_lines(result: ClassificationResult) -> RenderableType:
    """The evidence row: one line per signal and provider, in the style of the provider."""
    rows: dict[tuple[SignalKind, Provider], list[RenderableType]] = {}
    for item in result.evidence:
        name = Text(item.provider.value, style=PROVIDER_STYLES[item.provider])
        detail = item.detail.removesuffix(f" matches {item.provider.value}")  # the first column names the provider
        rows.setdefault((item.kind, item.provider), [name, Text(detail)])
    if not rows:
        return Text(_NONE)
    grid = Table.grid(padding=(0, 2))
    grid.add_column(no_wrap=True)
    grid.add_column(overflow="fold")  # a narrow console wraps a detail; it never cuts one
    for row in rows.values():
        grid.add_row(*row)
    return grid


def _mark(found: bool, detail: str = "") -> Text:
    """A green check mark with a detail, or a dim dash."""
    if not found:
        return Text(_NONE, style="dim")
    return Text.assemble(("✓", "bold green"), f" {detail}".rstrip())


def _tenant_text(result: ClassificationResult) -> Text:
    """The tenant row: the Microsoft Entra tenant that verified the domain, and its region.

    A ``?`` says that Microsoft gave no answer, which is not a "no".
    """
    if Check.TENANT in result.failed_checks:
        return Text("?", style="yellow")
    return _mark(result.tenant_id is not None, " · ".join(filter(None, [result.tenant_id, result.tenant_region])))


def card(result: ClassificationResult) -> RenderableType:
    """The card of one domain: the verdict, the MX networks, the evidence, and the extended check when it ran."""
    table = Table(box=box.ROUNDED, show_header=False, border_style="dim", padding=(0, 1))
    table.add_column(style="bold", no_wrap=True)
    table.add_column(overflow="fold")
    table.add_row("domain", Text(result.domain, style="bold"), end_section=True)
    table.add_row("mail", _mail_lines(result), end_section=True)
    table.add_row("mx", _mx_lines(result), end_section=True)
    table.add_row("evidence", _evidence_lines(result), end_section=True)
    if result.extended:
        table.add_row("tenant", _tenant_text(result))
    if not result.incomplete:
        return table
    failures = []
    if result.failed_lookups:
        failures.append(f"failed lookups: {', '.join(result.failed_lookups)}")
    if result.failed_checks:
        failures.append(f"no answer from: {', '.join(check.value for check in result.failed_checks)}")
    return Group(table, Text(f"(incomplete)  {' · '.join(failures)}", style="yellow"))
