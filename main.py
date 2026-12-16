import argparse
import json
import os
from rich.console import Console
from rich.table import Table
from modules.username_osint import scan_username
from core.custody import seal_evidence

console = Console()


def main():
    # argparse estrutura argumentos profissionais de linha de comando (-u / --username)
    # e gera automaticamente o menu de ajuda (-h / --help)
    parser = argparse.ArgumentParser(
        description="SpecterRecon - Console de Inteligência OSINT & Custódia Digital"
    )
    parser.add_argument(
        "-u", "--username", required=True, help="Identificador (username) alvo da coleta"
    )
    args = parser.parse_args()

    console.rule(f"[bold cyan]INVESTIGAÇÃO INICIADA: {args.username}[/bold cyan]")

    # Feedback visual durante requisições de rede síncronas
    with console.status("[bold green]Varrendo fontes abertas...[/bold green]"):
        profiles = scan_username(args.username)

    # Tabela estruturada para leitura rápida do analista no terminal
    table = Table(title="Pegadas Digitais Identificadas")
    table.add_column("Plataforma", style="cyan", no_wrap=True)
    table.add_column("Endpoint / Evidência", style="white")
    table.add_column("Status", style="bold green")

    for item in profiles:
        table.add_row(item["platform"], item["url"], item["status"])

    console.print(table)

    # Aplicação do selo forense e persistência estruturada em JSON
    dossier = seal_evidence(args.username, {"profiles": profiles})
    os.makedirs("reports", exist_ok=True)
    report_path = os.path.join("reports", f"{args.username}_dossier.json")

    with open(report_path, "w", encoding="utf-8") as f:
        json.dump(dossier, f, indent=2, ensure_ascii=False)

    console.print(f"\n[bold yellow]Dossiê lacrado salvo em:[/bold yellow] {report_path}")
    console.print(
        f"[bold yellow]Hash SHA-256:[/bold yellow] {dossier['metadata']['sha256_integrity']}"
    )


if __name__ == "__main__":
    main()
