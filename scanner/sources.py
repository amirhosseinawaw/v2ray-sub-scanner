"""Fetch proxy configs from public Telegram web previews and GitHub sources."""

from __future__ import annotations

import json
import os
import re
import urllib.error
import urllib.parse
import urllib.request
from concurrent.futures import ThreadPoolExecutor, as_completed
from typing import Any

from .parser import extract_uris_from_text

USER_AGENT = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
    "AppleWebKit/537.36 (KHTML, like Gecko) "
    "Chrome/131.0.0.0 Safari/537.36"
)

TG_CHANNEL_RE = re.compile(r"(?:https?://)?t\.me/(?:s/)?([A-Za-z0-9_]{4,64})", re.IGNORECASE)
TG_INVALID_NAMES = {"joinchat", "addstickers", "addemoji", "share", "proxy", "socks", "iv", "s"}


def http_get(
    url: str,
    timeout: int = 12,
    headers: dict[str, str] | None = None,
) -> str | None:
    req_headers = {"User-Agent": USER_AGENT, "Accept": "*/*"}
    if headers:
        req_headers.update(headers)
    req = urllib.request.Request(url, headers=req_headers)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            if resp.status >= 400:
                return None
            raw = resp.read(8 * 1024 * 1024)  # Cap at 8 MB per source.
            return raw.decode("utf-8", errors="ignore")
    except Exception:
        return None


def _normalize_channel_name(value: str) -> str | None:
    v = value.strip().lstrip("@")
    m = TG_CHANNEL_RE.match(v)
    if m:
        v = m.group(1)
    v = v.strip("/").split("?", 1)[0].split("/", 1)[0]
    if not re.fullmatch(r"[A-Za-z0-9_]{4,64}", v):
        return None
    if v.lower() in TG_INVALID_NAMES:
        return None
    return v


def load_dynamic_telegram_channels(
    list_urls: list[str],
    timeout: int = 12,
    max_channels: int = 25,
) -> list[str]:
    channels: list[str] = []
    seen: set[str] = set()
    for url in list_urls:
        text = http_get(url, timeout=timeout)
        if not text:
            continue
        for line in text.splitlines():
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            name = _normalize_channel_name(line)
            if not name or name.lower() in seen:
                continue
            seen.add(name.lower())
            channels.append(name)
            if len(channels) >= max_channels:
                return channels
    return channels


def fetch_telegram_channel(channel: str, timeout: int = 12) -> tuple[str, list[str]]:
    url = f"https://t.me/s/{channel}"
    html_text = http_get(url, timeout=timeout)
    if not html_text:
        return f"tg:{channel}", []
    # Focus on message text blocks when available to reduce noise.
    blocks = re.findall(
        r'class="tgme_widget_message_text[^"]*"[^>]*>(.*?)</div>',
        html_text,
        flags=re.DOTALL | re.IGNORECASE,
    )
    payload = "\n".join(blocks) if blocks else html_text
    uris = extract_uris_from_text(payload)
    return f"tg:{channel}", uris


def fetch_raw_url(url: str, timeout: int = 12) -> tuple[str, list[str]]:
    text = http_get(url, timeout=timeout)
    short = url.replace("https://raw.githubusercontent.com/", "gh:")
    if len(short) > 64:
        short = short[:61] + "..."
    if not text:
        return short, []
    return short, extract_uris_from_text(text)


def discover_github_raw_urls(
    search_cfg: dict[str, Any],
    timeout: int = 12,
) -> list[str]:
    """Use GitHub Search API to find recently updated public subscription repos."""
    if not search_cfg or not search_cfg.get("enabled", False):
        return []
    queries = search_cfg.get("queries", [])
    max_repos = int(search_cfg.get("max_repos_per_query", 5))
    candidate_files = search_cfg.get("candidate_files", [])
    token = os.environ.get("GITHUB_TOKEN") or os.environ.get("GH_TOKEN")
    headers = {"Accept": "application/vnd.github+json"}
    if token:
        headers["Authorization"] = f"Bearer {token}"

    discovered: list[str] = []
    seen_repos: set[str] = set()
    for q in queries:
        encoded = urllib.parse.quote(q, safe="")
        api_url = (
            f"https://api.github.com/search/repositories"
            f"?q={encoded}&sort=updated&order=desc&per_page={max_repos}"
        )
        body = http_get(api_url, timeout=timeout, headers=headers)
        if not body:
            continue
        try:
            data = json.loads(body)
        except Exception:
            continue
        for item in data.get("items", []):
            full_name = item.get("full_name")
            default_branch = item.get("default_branch") or "main"
            if not full_name or full_name in seen_repos:
                continue
            seen_repos.add(full_name)
            for rel_path in candidate_files:
                discovered.append(
                    f"https://raw.githubusercontent.com/{full_name}/{default_branch}/{rel_path}"
                )
    return discovered


def fetch_all_sources(
    config: dict[str, Any],
    max_workers: int = 12,
    verbose: bool = True,
) -> tuple[list[tuple[str, str]], dict[str, int]]:
    """Fetch candidate (uri, source) pairs from all configured Telegram & GitHub sources."""
    settings = config.get("settings", {})
    timeout = int(settings.get("request_timeout", 12))

    # Build deduplicated Telegram channel list.
    tg_channels: list[str] = []
    seen_tg: set[str] = set()
    for ch in config.get("telegram_channels", []):
        name = _normalize_channel_name(ch)
        if name and name.lower() not in seen_tg:
            seen_tg.add(name.lower())
            tg_channels.append(name)

    dynamic_urls = config.get("telegram_channel_list_urls", [])
    max_dyn = int(config.get("max_dynamic_telegram_channels", 25))
    if dynamic_urls and max_dyn > 0:
        dyn_channels = load_dynamic_telegram_channels(
            dynamic_urls, timeout=timeout, max_channels=max_dyn
        )
        for name in dyn_channels:
            if name.lower() not in seen_tg:
                seen_tg.add(name.lower())
                tg_channels.append(name)

    # Build deduplicated GitHub raw URL list.
    gh_urls: list[str] = []
    seen_gh: set[str] = set()
    for url in config.get("github_raw_urls", []):
        if url and url not in seen_gh:
            seen_gh.add(url)
            gh_urls.append(url)

    discovered = discover_github_raw_urls(config.get("github_search", {}), timeout=timeout)
    for url in discovered:
        if url not in seen_gh:
            seen_gh.add(url)
            gh_urls.append(url)

    if verbose:
        print(f"[fetch] Telegram channels: {len(tg_channels)} | GitHub raw URLs: {len(gh_urls)}")

    all_items: list[tuple[str, str]] = []
    source_stats: dict[str, int] = {}

    with ThreadPoolExecutor(max_workers=max_workers) as pool:
        futures = []
        for ch in tg_channels:
            futures.append(pool.submit(fetch_telegram_channel, ch, timeout))
        for url in gh_urls:
            futures.append(pool.submit(fetch_raw_url, url, timeout))

        for fut in as_completed(futures):
            try:
                source_name, uris = fut.result()
            except Exception:
                continue
            if not uris:
                continue
            source_stats[source_name] = len(uris)
            for uri in uris:
                all_items.append((uri, source_name))
            if verbose:
                print(f"  + {source_name}: {len(uris)} URIs")

    return all_items, source_stats
