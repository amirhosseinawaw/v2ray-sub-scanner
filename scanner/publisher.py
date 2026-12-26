"""Publish generated subscription files to GitHub Gist or GitHub Repository."""

from __future__ import annotations

import base64
import json
import os
import subprocess
import urllib.error
import urllib.request
from typing import Iterable

API_BASE = "https://api.github.com"

DEFAULT_PUBLISH_FILES = (
    "sub_base64.txt",
    "sub.txt",
    "top_base64.txt",
    "stats.json",
    "latest_status.md",
)


def _api_request(
    method: str,
    url: str,
    token: str,
    payload: dict | None = None,
    timeout: int = 20,
) -> tuple[int, dict]:
    data = json.dumps(payload).encode("utf-8") if payload is not None else None
    headers = {
        "Accept": "application/vnd.github+json",
        "Authorization": f"Bearer {token}",
        "User-Agent": "v2ray-sub-scanner/1.0",
        "X-GitHub-Api-Version": "2022-11-28",
    }
    if data is not None:
        headers["Content-Type"] = "application/json"

    req = urllib.request.Request(url, data=data, headers=headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            raw = resp.read().decode("utf-8", errors="ignore")
            return resp.status, json.loads(raw) if raw else {}
    except urllib.error.HTTPError as exc:
        body = exc.read().decode("utf-8", errors="ignore")
        try:
            err_json = json.loads(body)
        except Exception:
            err_json = {"message": body[:300]}
        return exc.code, err_json


def publish_to_gist(
    output_dir: str,
    gist_id: str,
    token: str,
    files: Iterable[str] = DEFAULT_PUBLISH_FILES,
    description: str = "Auto-updated V2Ray/Xray subscription",
) -> bool:
    """Update an existing GitHub Gist with subscription files (zero git history bloat)."""
    gist_files: dict[str, dict[str, str]] = {}
    for rel in files:
        path = os.path.join(output_dir, rel)
        if not os.path.isfile(path):
            continue
        with open(path, "r", encoding="utf-8") as f:
            content = f.read()
        if not content.strip():
            # Gist API rejects completely empty files.
            content = " "
        # Gist filenames cannot contain directory slashes.
        gist_name = rel.replace("/", "_").replace("\\", "_")
        gist_files[gist_name] = {"content": content}

    if not gist_files:
        print("[publish:gist] No output files found to upload.")
        return False

    status, resp = _api_request(
        "PATCH",
        f"{API_BASE}/gists/{gist_id}",
        token=token,
        payload={"description": description, "files": gist_files},
    )
    if 200 <= status < 300:
        print(f"[publish:gist] Updated gist {gist_id} ({len(gist_files)} files).")
        return True
    print(f"[publish:gist] Failed ({status}): {resp.get('message', resp)}")
    return False


def publish_to_repo_api(
    output_dir: str,
    repo: str,
    token: str,
    branch: str = "subs",
    path_prefix: str = "",
    files: Iterable[str] = DEFAULT_PUBLISH_FILES,
    commit_message: str = "chore: auto-update subscription",
) -> bool:
    """Upload files to a GitHub repo branch using the Contents REST API."""
    ok = True
    for rel in files:
        local_path = os.path.join(output_dir, rel)
        if not os.path.isfile(local_path):
            continue
        with open(local_path, "rb") as f:
            raw_bytes = f.read()

        remote_path = f"{path_prefix.strip('/')}/{rel}".lstrip("/")
        url = f"{API_BASE}/repos/{repo}/contents/{remote_path}"
        get_status, existing = _api_request("GET", f"{url}?ref={branch}", token=token)
        sha = existing.get("sha") if get_status == 200 else None

        payload: dict = {
            "message": commit_message,
            "content": base64.b64encode(raw_bytes).decode("ascii"),
            "branch": branch,
        }
        if sha:
            payload["sha"] = sha

        put_status, resp = _api_request("PUT", url, token=token, payload=payload)
        if 200 <= put_status < 300:
            continue
        ok = False
        print(f"[publish:repo] Failed for {remote_path} ({put_status}): {resp.get('message', resp)}")

    if ok:
        print(f"[publish:repo] Updated {repo}@{branch}.")
    return ok


def publish_via_git_orphan(
    output_dir: str,
    repo_dir: str,
    branch: str = "subs",
    remote: str = "origin",
    commit_message: str = "chore: auto-update subscription",
) -> bool:
    """Publish output_dir as a single orphan commit on `branch` to prevent repo bloat."""
    env = os.environ.copy()
    try:
        # Use a temporary worktree/index style via a staging subfolder inside output_dir?
        # Even simpler and safer: git init inside a temp copy and force-push only to `branch`.
        import shutil
        import tempfile

        origin_url = subprocess.check_output(
            ["git", "-C", repo_dir, "remote", "get-url", remote],
            text=True,
            stderr=subprocess.DEVNULL,
        ).strip()

        with tempfile.TemporaryDirectory() as tmp:
            for item in os.listdir(output_dir):
                src = os.path.join(output_dir, item)
                dst = os.path.join(tmp, item)
                if os.path.isdir(src):
                    shutil.copytree(src, dst)
                else:
                    shutil.copy2(src, dst)

            def run(cmd: list[str]) -> None:
                subprocess.run(cmd, cwd=tmp, env=env, check=True, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)

            run(["git", "init", "-b", branch])
            run(["git", "config", "user.name", "sub-scanner-bot"])
            run(["git", "config", "user.email", "sub-scanner-bot@users.noreply.github.com"])
            run(["git", "remote", "add", remote, origin_url])
            run(["git", "add", "-A"])
            run(["git", "commit", "-m", commit_message])
            run(["git", "push", "--force", remote, branch])

        print(f"[publish:git] Force-pushed single snapshot commit to {remote}/{branch}.")
        return True
    except subprocess.CalledProcessError as exc:
        err = exc.stderr.decode("utf-8", errors="ignore") if isinstance(exc.stderr, bytes) else str(exc.stderr)
        print(f"[publish:git] Failed: {err.strip()}")
        return False
    except Exception as exc:
        print(f"[publish:git] Failed: {exc}")
        return False
