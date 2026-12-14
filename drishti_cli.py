"""
DRISHTI Unified Pure-Python Security Suite CLI (`drishti_cli.py`)
Runs Nmap-style TCP/Banner Probe, HTTPX Tech Fingerprinter, OWASP ZAP Header/DAST Auditor,
Nuclei Misconfig Scanner, Trivy JS/Dep Auditor, and Report Synthesis from one single Python script.
"""

import argparse
import asyncio
import json
import sys
from pathlib import Path

ROOT_DIR = Path(__file__).resolve().parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from backend.services.nmap_adapter import nmap_adapter
from backend.services.httpx_adapter import pd_httpx_adapter
from backend.services.zap_adapter import zap_adapter
from backend.services.nuclei_adapter import nuclei_adapter
from backend.services.trivy_adapter import trivy_adapter
from backend.services.scanner_foundation import ScanProfile


async def run_unified_scan(target: str, tools: list[str], as_json: bool = False):
    scan_id = f"cli-{target.replace('.', '-')}"
    results = {}

    tool_map = {
        "nmap": (nmap_adapter, ScanProfile.BASIC_PORT_DISCOVERY),
        "httpx": (pd_httpx_adapter, ScanProfile.HTTP_SERVICE_DISCOVERY),
        "zap": (zap_adapter, ScanProfile.ZAP_PASSIVE_ANALYSIS),
        "nuclei": (nuclei_adapter, ScanProfile.NUCLEI_MISCONFIG_AUDIT),
        "trivy": (trivy_adapter, ScanProfile.TRIVY_FS_DEPENDENCIES),
    }

    for name in tools:
        if name not in tool_map:
            continue
        adapter, profile = tool_map[name]
        if not as_json:
            print(f"[*] Running {adapter.scanner_name} ({name}) against {target}...")
        res = await adapter.execute_scan(scan_id=scan_id, target=target, profile=profile)
        results[name] = {
            "status": res.status.value,
            "engine": res.scanner_version,
            "duration_seconds": res.duration_seconds,
            "summary": res.raw_output,
            "ports": [
                {"port": p.port, "service": p.service_name, "product": p.product, "version": p.version, "extra": p.extra_info}
                for h in res.hosts for p in h.ports
            ],
            "http_services": [
                {"url": s.url, "status": s.status_code, "title": s.title, "tech": s.technologies}
                for s in res.http_services
            ],
            "zap_alerts": [{"name": a.alert_name, "risk": a.risk, "url": a.url} for a in res.zap_alerts],
            "nuclei_findings": [{"id": n.template_id, "name": n.template_name, "severity": n.severity} for n in res.nuclei_findings],
            "trivy_findings": [{"id": t.vulnerability_id, "pkg": t.package_name, "severity": t.severity} for t in res.trivy_findings],
        }
        if not as_json:
            print(f"    -> {res.status.value} ({res.scanner_version}) in {res.duration_seconds}s | {res.raw_output}")

    if as_json:
        print(json.dumps({"target": target, "results": results}, indent=2))


def main():
    parser = argparse.ArgumentParser(description="DRISHTI Unified Pure-Python Security Scanner CLI")
    parser.add_argument("target", help="Target domain or IP (e.g. scanme.nmap.org or example.com)")
    parser.add_argument(
        "--tools",
        default="nmap,httpx,zap,nuclei,trivy",
        help="Comma-separated list of tools: nmap,httpx,zap,nuclei,trivy",
    )
    parser.add_argument("--json", action="store_true", help="Output structured JSON")
    args = parser.parse_args()
    tools = [t.strip().lower() for t in args.tools.split(",") if t.strip()]
    asyncio.run(run_unified_scan(args.target, tools, as_json=args.json))


if __name__ == "__main__":
    main()
