import argparse
import asyncio
import json
from pathlib import Path
import sys

from .benchmark import benchmark
from .models import resolve
from .orchestrator import collect
from .progress import ConsoleProgress


BANNER = r"""
     _ ____  ____
    | / ___||  _ \ ___  ___ ___  _ __
 _  | \___ \| |_) / _ \/ __/ _ \| '_ \
| |_| |___) |  _ <  __/ (_| (_) | | | |
 \___/|____/|_| \_\___|\___\___/|_| |_|
                     by naroSEC
"""


def print_banner(stream=None):
    print(BANNER, file=stream or sys.stderr)


def main():
    parser = argparse.ArgumentParser(description="JavaScript auditing from online targets or offline captures")
    commands = parser.add_subparsers(dest="command", required=True)
    audit = commands.add_parser("collect", help="Analyze response bodies from local HAR files or a local manifest")
    audit.add_argument("target", help="HTTP(S) target URL online; report label offline")
    audit.add_argument("--har", type=Path, action="append", default=[])
    audit.add_argument("--manifest", type=Path)
    audit.add_argument("--cookie", action="append", default=[], metavar="NAME=VALUE",
                       help="Target-host cookie for online collection; may be repeated")
    audit.add_argument("--cookies-file", type=Path, metavar="PATH",
                       help="JSON cookie list or Playwright storage-state file for online collection")
    audit.add_argument("--output", type=Path, default=Path("workspace/local-run"))
    audit.add_argument("--offline", action="store_true")
    audit.add_argument("--no-browser", action="store_true", help="Static-only diagnostic run")
    audit.add_argument("--no-framework-plugins", action="store_true", help=argparse.SUPPRESS)
    audit.add_argument("--no-static-ast", action="store_true", help=argparse.SUPPRESS)
    audit.add_argument("--no-route-navigation", action="store_true", help=argparse.SUPPRESS)
    audit.add_argument("--timeout", type=float, default=15)
    audit.add_argument("--retries", type=int, default=2)
    audit.add_argument("--max-routes", type=int, default=20)
    audit.add_argument("--max-assets", type=int, default=500)
    audit.add_argument("--settle-ms", type=int, default=750)
    audit.add_argument("--analysis-timeout", type=float, default=30,
                       help="Maximum seconds for analysis of one JavaScript response")
    audit.add_argument("--focus", nargs="?", const="", metavar="DOMAIN",
                       help="Only collect the target hostname family; optionally specify its parent domain")
    audit.add_argument("--no-source-maps", action="store_true",
                       help="Do not collect explicitly referenced Source Maps")
    audit.add_argument("--quiet", action="store_true", help="Disable live progress output")
    export = commands.add_parser("export-assets")
    export.add_argument("workspace", type=Path)
    export.add_argument("--format", choices=["urls", "json"], default="urls")
    bench = commands.add_parser("benchmark")
    bench.add_argument("workspace", type=Path)
    bench.add_argument("--expected", type=Path, required=True, help="JSON array of expected absolute asset URLs")
    bench.add_argument("--baseline", type=Path, help="JSON array of independently validated baseline URLs")
    endpoint = commands.add_parser("endpoints", help="Extract endpoints from a collected workspace")
    endpoint.add_argument("workspace", type=Path)
    endpoint.add_argument("--format", choices=["json", "urls"], default="json")
    endpoint.add_argument("--output", type=Path, help="Also write the formatted result to this file")
    endpoint.add_argument("--force", action="store_true", help="Ignore a matching cached analysis")
    endpoint.add_argument("--quiet", action="store_true", help="Disable live progress output")
    endpoint.add_argument("--kind", action="append", choices=["http-api", "graphql", "websocket", "sse", "form", "route", "document", "base-url"],
                          help="Only output selected endpoint kinds; may be repeated")
    endpoint.add_argument("--observed-only", action="store_true", help="Only output browser-observed endpoints")
    secret = commands.add_parser("secrets", help="Detect hardcoded secrets in a collected workspace")
    secret.add_argument("workspace", type=Path)
    secret.add_argument("--format", choices=["json", "text"], default="json")
    secret.add_argument("--output", type=Path, help="Also write the formatted result to this file")
    secret.add_argument("--force", action="store_true", help="Ignore a matching cached analysis")
    secret.add_argument("--quiet", action="store_true", help="Disable live progress output")
    secret.add_argument("--kind", action="append", help="Only output selected finding kinds; may be repeated")
    secret.add_argument("--min-severity", choices=["low", "medium", "high", "critical"], default="low")
    args = parser.parse_args()
    if not getattr(args, "quiet", False):
        print_banner()
    progress = ConsoleProgress(enabled=args.command in {"collect", "endpoints", "secrets"} and not getattr(args, "quiet", False))
    try:
        if args.command == "collect":
            target = resolve("", args.target)
            if not target:
                parser.error("target must be an absolute HTTP(S) URL")
            if args.offline:
                if not args.har and not args.manifest:
                    parser.error("Offline mode requires --har or --manifest")
                if args.cookie or args.cookies_file:
                    parser.error("--cookie and --cookies-file require online collection")
                result = collect(args.har, args.manifest, target, args.output, progress=progress,
                                 source_maps=not args.no_source_maps)
            else:
                from .cookies import CookieStore
                from .online import Online
                from .har import read_inputs
                cookie_store = CookieStore.from_inputs(target, args.cookie, args.cookies_file)
                result = asyncio.run(Online(target, args.output, args.timeout, args.retries,
                                            args.max_routes, args.max_assets, args.settle_ms, not args.no_browser,
                                            read_inputs(args.har, args.manifest), not args.no_framework_plugins,
                                            not args.no_static_ast, not args.no_route_navigation,
                                            progress=progress, focus=args.focus,
                                            source_maps=not args.no_source_maps,
                                            analysis_timeout=args.analysis_timeout,
                                            cookie_store=cookie_store).run_online())
        elif args.command == "export-assets":
            assets = json.loads((args.workspace / "metadata/assets.json").read_text(encoding="utf-8"))
            urls = sorted({a["url"] for a in assets if a["variants"]})
            print("\n".join(urls) if args.format == "urls" else json.dumps(urls, indent=2))
            return
        elif args.command == "endpoints":
            from .endpoints import analyze_workspace
            endpoints, endpoint_summary = analyze_workspace(args.workspace, force=args.force, progress=progress)
            if args.kind:
                endpoints = [item for item in endpoints if item["kind"] in args.kind]
            if args.observed_only:
                endpoints = [item for item in endpoints if any(e["observed"] for e in item["evidence"])]
            if args.format == "urls":
                rendered = "\n".join(sorted({item["url_pattern"] for item in endpoints}))
            else:
                rendered = json.dumps(endpoints, ensure_ascii=False, indent=2)
            if args.output:
                args.output.parent.mkdir(parents=True, exist_ok=True)
                args.output.write_text(rendered + ("\n" if rendered else ""), encoding="utf-8")
            progress.finish(True, endpoints=endpoint_summary["total"], observed=endpoint_summary["observed"])
            print(rendered)
            return
        elif args.command == "secrets":
            from .secrets import SEVERITY_ORDER, analyze_workspace
            secrets, secret_summary = analyze_workspace(args.workspace, force=args.force, progress=progress)
            minimum = SEVERITY_ORDER[args.min_severity]
            secrets = [item for item in secrets if SEVERITY_ORDER[item["severity"]] >= minimum]
            if args.kind:
                secrets = [item for item in secrets if item["kind"] in args.kind]
            if args.format == "text":
                rendered = "\n".join(
                    f'{item["id"]} [{item["severity"].upper()}] {item["kind"]} '
                    f'{item["evidence"][0]["source"]}:{item["evidence"][0]["line"]} {item["value"]}'
                    for item in secrets)
            else:
                rendered = json.dumps(secrets, ensure_ascii=False, indent=2)
            if args.output:
                args.output.parent.mkdir(parents=True, exist_ok=True)
                args.output.write_text(rendered + ("\n" if rendered else ""), encoding="utf-8")
            progress.finish(True, secrets=secret_summary["total"])
            print(rendered)
            return
        else:
            result = benchmark(args.workspace, args.expected, args.baseline)
        if args.command == "collect":
            progress.finish(True, assets=result.get("candidate_urls"), collected=result.get("collected_urls"),
                            failed=result.get("uncollected_urls"))
        print(json.dumps(result, ensure_ascii=True, indent=2))
    except (OSError, ValueError, KeyError, TypeError) as exc:
        if args.command in {"collect", "endpoints", "secrets"}:
            progress.finish(False)
        parser.exit(2, f"Error: {exc}\n")
