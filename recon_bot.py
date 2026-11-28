import socket, json, requests
from datetime import datetime, timezone
from rich.console import Console
from rich.table import Table

console = Console()
HEADERS = ["Strict-Transport-Security", "Content-Security-Policy", "X-Frame-Options", "X-Content-Type-Options", "Referrer-Policy"]

def audit(domain):
    ip = socket.gethostbyname(domain)
    resp = requests.get(f"https://{domain}", timeout=8)
    report = {"target": domain, "ip": ip, "timestamp": datetime.now(timezone.utc).isoformat(), "headers": {}}
    table = Table(title=f"Security Audit: {domain} ({ip})")
    table.add_column("Header", style="cyan")
    table.add_column("Status", style="bold")
    for h in HEADERS:
        present = h in resp.headers
        report["headers"][h] = resp.headers.get(h, "MISSING")
        table.add_row(h, "[green]PRESENT[/green]" if present else "[red]MISSING[/red]")
    console.print(table)
    with open(f"report_{domain.replace(".", "_")}.json", "w") as f:
        json.dump(report, f, indent=2)
    console.print("[green]Saved JSON report![/green]")

if __name__ == "__main__":
    audit("example.com")
