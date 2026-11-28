import os
import ssl
import socket
import json
import subprocess
import requests
import whois
import dns.resolver
from datetime import datetime, timezone
from rich.console import Console
from rich.table import Table
from fpdf import FPDF

console = Console()
HEADERS = [
    "Strict-Transport-Security",
    "Content-Security-Policy",
    "X-Frame-Options",
    "X-Content-Type-Options",
    "Referrer-Policy",
]


def check_whois(domain):
    try:
        w = whois.whois(domain)
        exp = w.expiration_date[0] if isinstance(w.expiration_date, list) else w.expiration_date
        return {
            "registrar": str(w.registrar or "Unknown"),
            "expires": str(exp),
        }
    except Exception as e:
        return {"registrar": "Unknown", "expires": f"Error: {e}"}


def check_dns(domain):
    res = {"mx": [], "spf": "MISSING", "dmarc": "MISSING"}
    try:
        res["mx"] = [str(r.exchange).rstrip(".") for r in dns.resolver.resolve(domain, "MX", lifetime=5)]
    except Exception:
        pass
    try:
        for r in dns.resolver.resolve(domain, "TXT", lifetime=5):
            txt = str(r).strip('"')
            if txt.startswith("v=spf1"):
                res["spf"] = txt
    except Exception:
        pass
    try:
        for r in dns.resolver.resolve(f"_dmarc.{domain}", "TXT", lifetime=5):
            txt = str(r).strip('"')
            if txt.startswith("v=DMARC1"):
                res["dmarc"] = txt
    except Exception:
        pass
    return res


def check_ssl(domain):
    ctx = ssl.create_default_context()
    try:
        with ctx.wrap_socket(socket.socket(), server_hostname=domain) as s:
            s.settimeout(6)
            s.connect((domain, 443))
            cert = s.getpeercert()
            exp = datetime.strptime(cert["notAfter"], "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
            days = (exp - datetime.now(timezone.utc)).days
            issuer = dict(x[0] for x in cert.get("issuer", [])).get("organizationName", "Unknown")
            return {
                "valid": days > 0,
                "expires": exp.strftime("%Y-%m-%d"),
                "days_left": days,
                "issuer": issuer,
            }
    except Exception as e:
        return {"valid": False, "error": str(e)}


def run_nmap(domain):
    try:
        out = subprocess.check_output(["nmap", "-F", "--open", "-T4", domain], text=True, timeout=45)
        return [line.strip() for line in out.splitlines() if "/tcp" in line and "open" in line]
    except Exception as e:
        return [f"Scan error: {e}"]


def generate_llm_summary(results):
    api_key = os.getenv("GEMINI_API_KEY", "").strip()
    if api_key:
        try:
            url = f"https://googleapis.com{api_key}"
            prompt = (
                "You are a cybersecurity consultant. Write a concise executive summary and "
                "prioritized remediation checklist (bullet points, plain text, no markdown bold marks) "
                "for these scan results:\n" + json.dumps(results)
            )
            r = requests.post(url, json={"contents": [{"parts": [{"text": prompt}]}]}, timeout=20)
            if r.status_code == 200:
                return r.json()["candidates"][0]["content"]["parts"][0]["text"].strip()
        except Exception:
            pass

    lines = ["Automated Executive Remediation Summary (Built-in Rule Engine):"]
    for r in results:
        miss_h = [k for k, v in r["headers"].items() if v == "MISSING"]
        if miss_h:
            lines.append(f"- {r['domain']}: implement missing HTTP security headers ({', '.join(miss_h)}) to harden browser defenses.")
        if r["dns"]["dmarc"] == "MISSING" or r["dns"]["spf"] == "MISSING":
            lines.append(f"- {r['domain']}: configure SPF and DMARC DNS TXT records to prevent email spoofing.")
    return "\n".join(lines)


def audit_domain(domain):
    console.print(f"\n[bold cyan]Auditing target:[/bold cyan] {domain}")
    ip = socket.gethostbyname(domain)
    whois_info = check_whois(domain)
    dns_info = check_dns(domain)
    ssl_info = check_ssl(domain)
    ports = run_nmap(domain)
    resp = requests.get(f"https://{domain}", timeout=8)
    hdrs = {h: resp.headers.get(h, "MISSING") for h in HEADERS}

    table = Table(title=f"Full Security Audit: {domain} ({ip})")
    table.add_column("Check", style="cyan")
    table.add_column("Result", style="bold")
    table.add_row("WHOIS Registrar", whois_info.get("registrar", "Unknown"))
    table.add_row("SSL Expiry", f"{ssl_info.get('expires', 'ERR')} ({ssl_info.get('days_left', 0)} days left)")
    table.add_row("DNS SPF", dns_info["spf"])
    table.add_row("DNS DMARC", dns_info["dmarc"])
    table.add_row("DNS MX", ", ".join(dns_info["mx"]) or "None")
    table.add_row("Open Ports", ", ".join(ports) or "None")
    for k, v in hdrs.items():
        table.add_row(k, "[red]MISSING[/red]" if v == "MISSING" else "[green]PRESENT[/green]")
    console.print(table)
    return {
        "domain": domain,
        "ip": ip,
        "whois": whois_info,
        "dns": dns_info,
        "ssl": ssl_info,
        "open_ports": ports,
        "headers": hdrs,
    }


def save_all_reports(results, summary):
    os.makedirs("reports", exist_ok=True)
    ts = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    with open("reports/audit_report.json", "w") as f:
        json.dump({"generated": ts, "summary": summary, "results": results}, f, indent=2)

    md = [f"# Security Audit Report\n_Generated: {ts}_\n\n## Executive Summary & Remediation\n{summary}\n"]
    html = [
        "<html><head><style>body{font-family:Arial,sans-serif;margin:36px;color:#222}"
        ".box{background:#f8fafc;border-left:4px solid #0284c7;padding:12px 16px;margin-bottom:24px;white-space:pre-wrap}"
        "table{border-collapse:collapse;width:100%;margin-bottom:20px}"
        "th,td{border:1px solid #ddd;padding:8px;text-align:left}"
        "th{background:#1e293b;color:#fff}.miss{color:#dc2626;font-weight:bold}"
        ".ok{color:#16a34a;font-weight:bold}</style></head>",
        f"<body><h1>Security Audit Report</h1><p>Generated: {ts}</p><div class='box'>{summary}</div>",
    ]

    pdf = FPDF()
    pdf.add_page()
    pdf.set_font("Helvetica", "B", 16)
    pdf.cell(0, 10, "Security Audit Report", ln=True)
    pdf.set_font("Helvetica", "", 10)
    pdf.cell(0, 7, f"Generated: {ts}", ln=True)
    pdf.multi_cell(0, 6, summary.encode("latin-1", "replace").decode("latin-1"))
    pdf.ln(4)

    for r in results:
        exp = r["ssl"].get("expires", "N/A")
        days = r["ssl"].get("days_left", 0)
        ports_str = ", ".join(r["open_ports"]) or "None"
        mx_s = ", ".join(r["dns"]["mx"]) or "None"

        md.append(
            f"## {r['domain']} ({r['ip']})\n"
            f"- **WHOIS:** {r['whois']['registrar']} (Expires: {r['whois']['expires']})\n"
            f"- **SSL:** Expires {exp} ({days} days left)\n"
            f"- **DNS:** SPF=`{r['dns']['spf']}` | DMARC=`{r['dns']['dmarc']}` | MX={mx_s}\n"
            f"- **Open Ports:** {ports_str}\n\n| Check | Status |\n|---|---|"
        )
        html.append(
            f"<h2>{r['domain']} ({r['ip']})</h2>"
            f"<p><b>WHOIS:</b> {r['whois']['registrar']} (Expires: {r['whois']['expires']})<br>"
            f"<b>SSL:</b> Expires {exp} ({days} days left)<br>"
            f"<b>DNS:</b> SPF={r['dns']['spf']} | DMARC={r['dns']['dmarc']} | MX={mx_s}<br>"
            f"<b>Open Ports:</b> {ports_str}</p>"
            "<table><tr><th>Security Header</th><th>Status</th></tr>"
        )

        pdf.set_font("Helvetica", "B", 12)
        pdf.cell(0, 8, f"Target: {r['domain']} ({r['ip']})", ln=True)
        pdf.set_font("Helvetica", "", 9)
        pdf.multi_cell(
            0,
            5,
            f"WHOIS: {r['whois']['registrar']} | SSL: {exp} ({days} days left)\n"
            f"DNS SPF: {r['dns']['spf']} | DMARC: {r['dns']['dmarc']}\n"
            f"Open Ports: {ports_str}",
        )

        for k, v in r["headers"].items():
            md.append(f"| {k} | {v} |")
            cls = "miss" if v == "MISSING" else "ok"
            html.append(f"<tr><td>{k}</td><td class='{cls}'>{v}</td></tr>")
            pdf.cell(0, 5, f"  - {k}: {v}", ln=True)

        html.append("</table>")
        pdf.ln(3)

    with open("reports/audit_report.md", "w") as f:
        f.write("\n".join(md))
    with open("reports/audit_report.html", "w") as f:
        f.write("\n".join(html) + "</body></html>")
    pdf.output("reports/audit_report.pdf")
    console.print("\n[bold green]Saved reports/audit_report.json, .md, .html, and .pdf![/bold green]")


if __name__ == "__main__":
    with open("targets.txt") as f:
        targets = [t.strip() for t in f if t.strip()]
    all_results = [audit_domain(t) for t in targets]
    summary = generate_llm_summary(all_results)
    save_all_reports(all_results, summary)
    