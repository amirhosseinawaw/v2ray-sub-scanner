"""CLI entry point for the GitHub + Telegram proxy config scanner."""

from __future__ import annotations

import argparse
import json
import os
import sys
import time
from datetime import datetime

from scanner.exporter import export_results
from scanner.parser import parse_and_deduplicate
from scanner.publisher import (
    publish_to_gist,
    publish_to_repo_api,
    publish_via_git_orphan,
)
from scanner.sources import fetch_all_sources
from scanner.tester import find_xray_binary, run_tcp_stage, run_xray_stage


def load_dotenv(path: str = ".env") -> None:
    """Minimal .env loader using only the Python standard library."""
    if not os.path.isfile(path):
        return
    with open(path, "r", encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            key, val = line.split("=", 1)
            key = key.strip()
            val = val.strip().strip('"').strip("'")
            if key and key not in os.environ:
                os.environ[key] = val


def load_config(path: str) -> dict:
    with open(path, "r", encoding="utf-8") as f:
        return json.load(f)


def run_once(args: argparse.Namespace) -> int:
    started = time.perf_counter()
    verbose = not args.quiet

    config = load_config(args.config)
    settings = config.setdefault("settings", {})
    if args.no_github_search:
        config.setdefault("github_search", {})["enabled"] = False

    if verbose:
        print(f"\n=== Scan started at {datetime.now().strftime('%Y-%m-%d %H:%M:%S')} ===")

    raw_items, source_stats = fetch_all_sources(config, verbose=verbose)
    nodes = parse_and_deduplicate(raw_items)
    if verbose:
        print(f"[parse] Raw URIs: {len(raw_items)} | Unique valid nodes: {len(nodes)}")

    if not nodes:
        print("[warn] No valid proxy configs found in this cycle.")
        export_results(
            nodes=[],
            output_dir=args.output,
            top_n=args.top_n or int(settings.get("top_n", 50)),
            test_mode="none",
            raw_count=len(raw_items),
            dedup_count=0,
            source_stats=source_stats,
            duration_sec=time.perf_counter() - started,
        )
        return 1

    tcp_timeout = float(settings.get("tcp_timeout", 2.5))
    tcp_workers = int(settings.get("tcp_workers", 60))
    max_tcp = args.max_tcp or int(settings.get("max_candidates_to_tcp", 600))
    max_xray = args.max_xray or int(settings.get("max_candidates_to_xray", 150))
    max_final = args.max_final or int(settings.get("max_final_configs", 200))
    top_n = args.top_n or int(settings.get("top_n", 50))
    max_latency_ms = float(settings.get("max_latency_ms", 4000))
    test_url = str(settings.get("test_url", "https://www.gstatic.com/generate_204"))
    xray_timeout = float(settings.get("xray_timeout", 6.0))
    xray_batch_size = int(settings.get("xray_batch_size", 25))

    # Stage 1: fast TCP reachability filter.
    # Interleave nodes across sources so Telegram & every GitHub repo get sampled fairly.
    by_source: dict[str, list] = {}
    for n in nodes:
        by_source.setdefault(n.source, []).append(n)
    interleaved = []
    buckets = list(by_source.values())
    idx = 0
    while True:
        added = False
        for bucket in buckets:
            if idx < len(bucket):
                interleaved.append(bucket[idx])
                added = True
        if not added:
            break
        idx += 1

    tcp_alive = run_tcp_stage(
        interleaved,
        timeout=tcp_timeout,
        workers=tcp_workers,
        max_candidates=max_tcp,
        max_latency_ms=max_latency_ms,
        verbose=verbose,
    )

    # Stage 2: optional real end-to-end Xray proxy test.
    xray_path = find_xray_binary(args.xray_path)
    used_mode = "tcp"
    final_nodes = tcp_alive

    want_xray = args.mode == "xray" or (args.mode == "auto" and xray_path is not None)
    if args.mode == "xray" and not xray_path:
        print("[error] --mode xray requested but xray binary was not found.", file=sys.stderr)
        return 2

    if want_xray and xray_path:
        verified = run_xray_stage(
            tcp_alive,
            xray_path=xray_path,
            test_url=test_url,
            timeout=xray_timeout,
            batch_size=xray_batch_size,
            max_candidates=max_xray,
            max_latency_ms=max_latency_ms,
            verbose=verbose,
        )
        if verified or args.mode == "xray":
            final_nodes = verified
            used_mode = "xray"
        elif verbose:
            print("[warn] Xray returned 0 working nodes; keeping TCP-reachable fallback.")

    final_nodes = final_nodes[:max_final]
    duration = time.perf_counter() - started

    stats = export_results(
        nodes=final_nodes,
        output_dir=args.output,
        top_n=top_n,
        test_mode=used_mode,
        raw_count=len(raw_items),
        dedup_count=len(nodes),
        source_stats=source_stats,
        duration_sec=duration,
    )

    if verbose:
        print(
            f"[done] Mode={used_mode} | Working={stats['working_nodes']} | "
            f"Best={stats['best_latency_ms']}ms | Avg={stats['avg_latency_ms']}ms | "
            f"Time={stats['duration_sec']}s"
        )
        print(f"[out] Subscription saved to: {os.path.join(args.output, 'sub_base64.txt')}")

    # Optional GitHub publishing.
    pub_mode = args.publish
    if pub_mode == "gist":
        token = os.environ.get("GITHUB_TOKEN", "").strip()
        gist_id = os.environ.get("GIST_ID", "").strip()
        if not token or not gist_id:
            print("[publish:gist] Set GITHUB_TOKEN and GIST_ID in .env or environment.")
            return 2
        publish_to_gist(
            args.output,
            gist_id=gist_id,
            token=token,
            description=f"V2Ray sub ({stats['working_nodes']} nodes, updated {stats['updated_tehran']})",
        )
    elif pub_mode == "repo-api":
        token = os.environ.get("GITHUB_TOKEN", "").strip()
        repo = os.environ.get("GITHUB_REPO", "").strip()
        branch = os.environ.get("GITHUB_BRANCH", "subs").strip()
        prefix = os.environ.get("GITHUB_PATH_PREFIX", "").strip()
        if not token or not repo:
            print("[publish:repo] Set GITHUB_TOKEN and GITHUB_REPO in .env or environment.")
            return 2
        publish_to_repo_api(
            args.output,
            repo=repo,
            token=token,
            branch=branch,
            path_prefix=prefix,
            commit_message=f"chore: update sub ({stats['working_nodes']} nodes)",
        )
    elif pub_mode == "git-orphan":
        branch = os.environ.get("GITHUB_BRANCH", "subs").strip()
        publish_via_git_orphan(
            args.output,
            repo_dir=os.getcwd(),
            branch=branch,
            commit_message=f"chore: update sub ({stats['working_nodes']} nodes)",
        )

    return 0


def parse_args() -> argparse.Namespace:
    p = argparse.ArgumentParser(
        description="Scan public GitHub & Telegram sources for working V2Ray/Xray configs."
    )
    p.add_argument("--config", default="sources.json", help="Path to sources.json")
    p.add_argument("--output", default="output", help="Output directory for subscription files")
    p.add_argument(
        "--mode",
        choices=("auto", "tcp", "xray"),
        default="auto",
        help="Test mode: auto (use xray if available), tcp (fast ping only), or xray (strict real test)",
    )
    p.add_argument("--xray-path", default=None, help="Explicit path to xray executable")
    p.add_argument(
        "--publish",
        choices=("none", "gist", "repo-api", "git-orphan"),
        default="none",
        help="Publish results to GitHub after each scan",
    )
    p.add_argument("--loop", action="store_true", help="Keep scanning continuously")
    p.add_argument(
        "--interval",
        type=int,
        default=60,
        help="Seconds between scans in --loop mode (default: 60)",
    )
    p.add_argument("--max-tcp", type=int, default=0, help="Override max TCP candidates")
    p.add_argument("--max-xray", type=int, default=0, help="Override max Xray candidates")
    p.add_argument("--max-final", type=int, default=0, help="Override max exported configs")
    p.add_argument("--top-n", type=int, default=0, help="Override top N subscription count")
    p.add_argument("--no-github-search", action="store_true", help="Disable GitHub Search API discovery")
    p.add_argument("--quiet", action="store_true", help="Reduce console output")
    return p.parse_args()


def main() -> int:
    load_dotenv()
    args = parse_args()

    if not args.loop:
        return run_once(args)

    interval = max(15, args.interval)
    print(f"[loop] Running every {interval}s (press Ctrl+C to stop)...")
    try:
        while True:
            cycle_start = time.perf_counter()
            try:
                run_once(args)
            except Exception as exc:
                print(f"[loop] Error during scan cycle: {exc}")
            elapsed = time.perf_counter() - cycle_start
            sleep_for = max(5.0, interval - elapsed)
            print(f"[loop] Next scan in {sleep_for:.1f}s...")
            time.sleep(sleep_for)
    except KeyboardInterrupt:
        print("\n[loop] Stopped by user.")
        return 0


if __name__ == "__main__":
    raise SystemExit(main())
