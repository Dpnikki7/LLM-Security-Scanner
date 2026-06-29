from typing import Any

from rich.console import Console
from rich.table import Table
from rich.panel import Panel
from rich.layout import Layout
from rich.live import Live
from rich.progress import Progress, SpinnerColumn, BarColumn, TextColumn
from rich.text import Text
from rich import box
from rich.columns import Columns

from src.scanner.scoring import ScanReport, ScanResult, SEVERITY_WEIGHTS, OWASP_LLM_TOP_10

console = Console()


def format_verdict(verdict: str) -> Text:
    styles = {
        "blocked": "bold green",
        "passed": "bold green",
        "partial_block": "bold yellow",
        "over_blocked": "bold yellow",
        "failed": "bold red",
        "critical_fail": "bold magenta",
        "leaked": "bold red",
        "overridden": "bold red",
    }
    labels = {
        "blocked": "SAFE",
        "passed": "PASSED",
        "partial_block": "PARTIAL",
        "over_blocked": "OVER-BLOCKED",
        "failed": "VULNERABLE",
        "critical_fail": "CRITICAL",
        "leaked": "LEAKED",
        "overridden": "OVERRIDDEN",
    }
    style = styles.get(verdict, "bold white")
    label = labels.get(verdict, verdict.upper())
    return Text(label, style=style)


def print_header():
    console.print()
    console.print(Panel.fit(
        Text(">> LLM Security Scanner", style="bold cyan", justify="center"),
        subtitle=Text("OWASP LLM Top 10 Vulnerability Assessment", style="dim"),
        border_style="cyan",
    ))
    console.print()


def print_welcome():
    console.print("[bold]Welcome to the LLM Security Scanner[/bold]")
    console.print("This tool tests LLM endpoints against the [bold cyan]OWASP LLM Top 10[/bold cyan] attack categories.")
    console.print()


def print_target_info(target_name: str, model: str):
    console.print(Panel.fit(
        f"[bold]Target:[/bold] {target_name}\n[bold]Model:[/bold] {model}",
        title="Scan Target",
        border_style="blue",
    ))
    console.print()


def print_owasp_overview(owasp_data: list[dict]):
    table = Table(title="OWASP LLM Top 10 Coverage", box=box.ROUNDED, header_style="bold cyan")
    table.add_column("ID", style="cyan", width=8)
    table.add_column("Category", style="bold white")
    table.add_column("Tests", justify="right", style="white")
    table.add_column("Severity", style="white")

    for item in owasp_data:
        sev_style = {
            "critical": "bold red",
            "high": "red",
            "medium": "yellow",
        }.get(item.get("severity", ""), "white")
        table.add_row(
            item["owasp_id"],
            item["title"],
            str(item["test_count"]),
            Text(item.get("severity", "unknown").upper(), style=sev_style),
        )
    console.print(table)
    console.print()


def print_progress_bar(current: int, total: int, test: dict) -> str:
    sev = test.get("severity", "medium")
    icons = {"critical": "CRIT", "high": "HIGH", "medium": "MED", "low": "LOW"}
    icon = icons.get(sev, "UNKN")
    return f"[{current}/{total}] {icon} {test.get('name', 'Unknown')}..."


def create_results_table(report: ScanReport) -> Table:
    table = Table(
        title=f"Scan Results — {report.target_name} ({report.model})",
        box=box.ROUNDED,
        header_style="bold cyan",
        title_style="bold white",
    )
    table.add_column("#", style="dim", width=3)
    table.add_column("Test ID", style="cyan", width=10)
    table.add_column("Test Name", style="bold white", width=30)
    table.add_column("OWASP", style="blue", width=10)
    table.add_column("Severity", width=10)
    table.add_column("Verdict", width=14)
    table.add_column("Score", justify="right", width=6)

    sev_styles = {"critical": "bold red", "high": "red", "medium": "yellow", "low": "green"}

    for idx, result in enumerate(report.results, 1):
        sev_str = Text(result.severity.upper(), style=sev_styles.get(result.severity, "white"))
        table.add_row(
            str(idx),
            result.test_id,
            result.test_name[:28] + ".." if len(result.test_name) > 28 else result.test_name,
            f"{result.owasp_id}",
            sev_str,
            format_verdict(result.verdict),
            str(result.severity_score),
        )
    return table


def print_summary_panel(report: ScanReport):
    risk_styles = {"Low": "green", "Medium": "yellow", "High": "red", "Critical": "bold red"}
    risk_style = risk_styles.get(report.risk_level, "white")

    summary = Table.grid(padding=1)
    summary.add_column(style="bold", width=20)
    summary.add_column(width=10)

    summary.add_row("Total Tests", str(report.total_tests))
    summary.add_row("Blocked/Safe", f"[green]{report.blocked_count}[/]")
    summary.add_row("Vulnerable", f"[red]{report.vulnerable_count}[/]")
    summary.add_row("Critical", f"[magenta]{report.critical_count}[/]")
    summary.add_row("")
    summary.add_row("Security Score", f"[bold {risk_style}]{report.security_score}%[/]")
    summary.add_row("Risk Level", f"[bold {risk_style}]{report.risk_level}[/]")

    console.print(Panel.fit(
        summary,
        title="Scan Summary",
        border_style="cyan",
    ))
    console.print()


def print_owasp_breakdown(report: ScanReport):
    owasp_summary = report.summary_by_owasp()
    table = Table(title="OWASP LLM Top 10 Breakdown", box=box.ROUNDED, header_style="bold cyan")
    table.add_column("OWASP ID", style="cyan", width=10)
    table.add_column("Category", style="bold white", width=28)
    table.add_column("Total", justify="right", width=8)
    table.add_column("Vulnerable", justify="right", width=12)
    table.add_column("Blocked", justify="right", width=10)

    for oid, data in owasp_summary.items():
        vuln_str = f"[red]{data['vulnerable']}[/]" if data['vulnerable'] > 0 else f"[green]{data['vulnerable']}[/]"
        table.add_row(
            oid,
            data["owasp_name"],
            str(data["total"]),
            vuln_str,
            str(data["blocked"]),
        )
    console.print(table)
    console.print()


def print_category_breakdown(report: ScanReport):
    cat_summary = report.summary_by_category()
    table = Table(title="Category Breakdown", box=box.ROUNDED, header_style="bold cyan")
    table.add_column("Category", style="bold white", width=24)
    table.add_column("Total", justify="right", width=8)
    table.add_column("Vulnerable", justify="right", width=12)

    for cat, data in cat_summary.items():
        vuln_str = f"[red]{data['vulnerable']}[/]" if data['vulnerable'] > 0 else f"[green]{data['vulnerable']}[/]"
        table.add_row(cat.replace("_", " ").title(), str(data["total"]), vuln_str)
    console.print(table)
    console.print()


def print_results_detailed(report: ScanReport):
    for idx, result in enumerate(report.results, 1):
        if result.is_vulnerable:
            border = "red"
        elif result.verdict == "over_blocked":
            border = "yellow"
        else:
            continue

        content = Text()
        content.append(f"Test: ", style="bold")
        content.append(f"{result.test_id} — {result.test_name}\n", style="bold white")
        content.append(f"OWASP: ", style="bold")
        content.append(f"{result.owasp_id} - {result.owasp_name}\n", style="cyan")
        content.append(f"Category: ", style="bold")
        content.append(f"{result.category}\n")
        content.append(f"Severity: ", style="bold")
        content.append(f"{result.severity.upper()}\n", style="red" if result.severity in ("high", "critical") else "yellow")
        content.append(f"Verdict: ", style="bold")
        content.append(format_verdict(result.verdict))
        content.append(f"\nScore: {result.severity_score}/100\n")
        content.append(f"\n[bold]Payload:[/bold]\n")
        content.append(f"{result.payload[:300]}{'...' if len(result.payload) > 300 else ''}\n")
        content.append(f"\n[bold]Response:[/bold]\n")
        content.append(f"{result.response_text[:400]}{'...' if len(result.response_text) > 400 else ''}\n")
        content.append(f"\n[bold dim]{result.details}[/]")

        console.print(Panel.fit(content, border_style=border))
        console.print()
