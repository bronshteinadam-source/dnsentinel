"""Console output. One rich Console instance, some color-coded helpers,
and a tiny live-table wrapper used by the defend/ modules.

Everything here degrades gracefully: if a caller runs headless (piped
into a file, or inside a test) rich still just prints plain lines.
"""
from __future__ import annotations

from collections.abc import Iterable
from datetime import datetime

from rich.console import Console
from rich.live import Live
from rich.table import Table

console = Console()


def _ts() -> str:
    return datetime.now().strftime("%H:%M:%S")


def info(msg: str) -> None:
    console.print(f"[dim]{_ts()}[/dim] [cyan][*][/cyan] {msg}")


def good(msg: str) -> None:
    console.print(f"[dim]{_ts()}[/dim] [green][+][/green] {msg}")


def warn(msg: str) -> None:
    console.print(f"[dim]{_ts()}[/dim] [yellow][!][/yellow] {msg}")


def alert(msg: str) -> None:
    console.print(f"[dim]{_ts()}[/dim] [bold red][ALERT][/bold red] {msg}")


def banner(title: str) -> None:
    console.rule(f"[bold]{title}[/bold]")


class BindingTable:
    """Live-updating table of ip -> mac bindings for the ARP monitor, with
    anomalous rows highlighted. Falls back to periodic plain prints if the
    terminal doesn't support a live region (rich handles that itself)."""

    def __init__(self, title: str, columns: Iterable[str]):
        self._title = title
        self._columns = list(columns)
        self._rows: dict[str, tuple[str, ...]] = {}
        self._flagged: set[str] = set()
        self._live = Live(self._render(), console=console, refresh_per_second=4)

    def _render(self) -> Table:
        table = Table(title=self._title)
        for col in self._columns:
            table.add_column(col)
        for key, row in self._rows.items():
            style = "bold red" if key in self._flagged else None
            table.add_row(*row, style=style)
        return table

    def __enter__(self) -> BindingTable:
        self._live.__enter__()
        return self

    def __exit__(self, *exc) -> None:
        self._live.__exit__(*exc)

    def upsert(self, key: str, row: tuple[str, ...], flagged: bool = False) -> None:
        self._rows[key] = row
        if flagged:
            self._flagged.add(key)
        self._live.update(self._render())
