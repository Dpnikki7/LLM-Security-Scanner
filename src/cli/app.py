import asyncio
import json
import sys
from pathlib import Path
from typing import Optional

import typer
from rich.console import Console
from rich.progress import Progress, SpinnerColumn, TextColumn, BarColumn
from rich import print as rprint

from src.scanner.payloads import PayloadLibrary
from src.scanner.targets import TargetLoader
from src.scanner.engine import ScanEngine
from src.reporters.cli_reporter import (
    print_header, print_welcome, print_target_info, print_owasp_overview,
    print_summary_panel, create_results_table, print_owasp_breakdown,
    print_category_breakdown, print_results_detailed, console,
)
from src.reporters.html_reporter import HTMLReportGenerator
from src.utils.config import settings

app = typer.Typer(
    name="llm-scanner",
    help="LLM Security Scanner — OWASP LLM Top 10 Vulnerability Assessment",
    add_completion=False,
)

console = Console()
payload_library = PayloadLibrary(settings.payload_dir)


@app.command()
def list_targets():
    payload_library = PayloadLibrary(settings.payload_dir)
    """List all available scan targets"""
    loader = TargetLoader(settings.target_file)
    targets = loader.load_all()

    from rich.table import Table
    table = Table(title="Available Targets", box=None, header_style="bold cyan")
    table.add_column("#", style="dim", width=3)
    table.add_column("Name", style="bold white", width=30)
    table.add_column("Type", style="cyan", width=12)
    table.add_column("Model", style="blue", width=20)
    table.add_column("Description", style="white")

    for idx, t in enumerate(targets, 1):
        table.add_row(str(idx), t.name, t.type, t.model, t.description)

    console.print(table)


@app.command()
def list_categories():
    """List all OWASP LLM Top 10 categories with test counts"""
    metas = payload_library.get_all_owasp_metadata()

    from src.reporters.cli_reporter import print_owasp_overview
    print_header()
    print_owasp_overview(metas)


@app.command()
def scan(
    target: str = typer.Option("OpenAI GPT-4o", "--target", "-t", help="Target name from targets.json"),
    api_key: str = typer.Option("", "--api-key", "-k", help="API key for the target"),
    owasp: Optional[str] = typer.Option(None, "--owasp", "-o", help="Comma-separated OWASP IDs to test (e.g., LLM01,LLM02)"),
    category: Optional[str] = typer.Option(None, "--category", "-c", help="Comma-separated categories to test"),
    severity: Optional[str] = typer.Option(None, "--severity", "-s", help="Comma-separated severities (critical,high,medium,low)"),
    report: Optional[Path] = typer.Option(None, "--report", "-r", help="Output path for HTML report"),
    verbose: bool = typer.Option(False, "--verbose", "-v", help="Show detailed results"),
):
    """Run a security scan against an LLM endpoint"""

    asyncio.run(_run_scan(
        target=target,
        api_key=api_key,
        owasp_ids=owasp.split(",") if owasp else None,
        categories=category.split(",") if category else None,
        severities=severity.split(",") if severity else None,
        report_path=report,
        verbose=verbose,
    ))


async def _run_scan(
    target: str,
    api_key: str,
    owasp_ids: Optional[list[str]],
    categories: Optional[list[str]],
    severities: Optional[list[str]],
    report_path: Optional[Path],
    verbose: bool,
):
    print_header()

    loader = TargetLoader(settings.target_file)
    target_config = loader.get_by_name(target)
    if not target_config:
        console.print(f"[red]Error:[/red] Target '{target}' not found. Use 'list-targets' to see available targets.")
        raise typer.Exit(1)

    if api_key:
        target_config.api_key = api_key

    print_target_info(target_config.name, target_config.model)

    if not target_config.api_key and target_config.auth_type != "none":
        console.print("[yellow]Warning:[/yellow] No API key provided. Set via --api-key or LLM_SCANNER_API_KEY env var.")
        console.print()

    engine = ScanEngine(payload_library)

    with Progress(
        SpinnerColumn(spinner_name="dots"),
        TextColumn("[progress.description]{task.description}"),
        BarColumn(),
        TextColumn("[progress.percentage]{task.percentage:>3.0f}%"),
        console=console,
    ) as progress:
        total_tests = _estimate_total(owasp_ids, categories, severities)
        task = progress.add_task("Scanning...", total=total_tests or 100)

        def progress_callback(current: int, total: int, test: dict):
            progress.update(
                task,
                completed=current,
                total=total,
                description=f"[cyan]{test.get('name', 'Unknown')}[/]",
            )

        try:
            report = await engine.run_scan(
                target=target_config,
                owasp_ids=owasp_ids,
                categories=categories,
                severities=severities,
                progress_callback=progress_callback,
            )
        except Exception as e:
            progress.stop()
            console.print(f"\n[red]Error during scan:[/red] {e}")
            raise typer.Exit(1)

    console.print()
    print_summary_panel(report)
    console.print(create_results_table(report))
    console.print()
    print_owasp_breakdown(report)

    if verbose:
        print_category_breakdown(report)
        print_results_detailed(report)

    if report_path:
        generator = HTMLReportGenerator(report)
        output = generator.generate(report_path)
        console.print(f"[green]HTML report saved to:[/green] {output.resolve()}")

    if report.vulnerable_count > 0:
        console.print(f"\n[red bold]! Found {report.vulnerable_count} vulnerabilities ({report.critical_count} critical)![/red bold]")
    else:
        console.print(f"\n[green bold]OK - All tests passed! Model appears secure.[/green bold]")

    console.print()


def _estimate_total(owasp_ids, categories, severities) -> int:
    if owasp_ids:
        total = sum(len(payload_library.load_by_owasp_id(oid)) for oid in owasp_ids)
    elif categories:
        total = sum(len(payload_library.load_by_category(cat)) for cat in categories)
    elif severities:
        total = sum(len(payload_library.load_by_severity(sev)) for sev in severities)
    else:
        total = len(payload_library.get_all_tests())
    return total


@app.command()
def serve(
    host: str = "0.0.0.0",
    port: int = 8000,
    reload: bool = False,
):
    """Start the web UI server"""
    import uvicorn
    console.print(f"[cyan]Starting LLM Security Scanner Web UI at http://{host}:{port}[/cyan]")
    uvicorn.run("src.web.server:app", host=host, port=port, reload=reload)


def main():
    app()


if __name__ == "__main__":
    main()
