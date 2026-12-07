"""Minimal GitHub REST client using only the standard library.

- Uses GITHUB_TOKEN when provided (GitHub Actions supplies one automatically).
- Retries 5xx and network errors with exponential backoff.
- Waits out short rate limits; raises RateLimited for long ones so the scan stops cleanly.
- Never logs the token or request headers.
"""
import base64
import json
import time
import urllib.error
import urllib.parse
import urllib.request

from .logger import get_logger

API = "https://api.github.com"
log = get_logger()


class GitHubError(Exception):
    """Any non-rate-limit failure. Message never contains credentials."""


class RateLimited(GitHubError):
    """Rate limit hit and the required wait is longer than max_wait."""


def _hget(headers, name):
    if headers is None:
        return None
    value = headers.get(name)
    if value is None:
        value = headers.get(name.lower())
    return value


class GitHubClient:
    def __init__(self, token=None, max_retries=3, max_wait=900, opener=None, sleep=None):
        self.token = token or None
        self.max_retries = max_retries
        self.max_wait = max_wait
        self._open = opener or urllib.request.urlopen
        self._sleep = sleep or time.sleep
        self.calls = 0
        self.remaining = None

    def _headers(self):
        headers = {
            "Accept": "application/vnd.github+json",
            "X-GitHub-Api-Version": "2022-11-28",
            "User-Agent": "github-hunter-247",
        }
        if self.token:
            headers["Authorization"] = f"Bearer {self.token}"
        return headers

    def _track(self, headers):
        remaining = _hget(headers, "X-RateLimit-Remaining")
        if remaining is not None:
            try:
                self.remaining = int(remaining)
            except ValueError:
                pass

    def _wait_seconds(self, headers):
        retry_after = _hget(headers, "Retry-After")
        if retry_after is not None:
            try:
                return max(1, int(retry_after))
            except ValueError:
                pass
        reset = _hget(headers, "X-RateLimit-Reset")
        if reset is not None:
            try:
                return max(1, int(reset) - int(time.time()) + 1)
            except ValueError:
                pass
        return 60

    def _is_rate_limited(self, err):
        return (
            _hget(err.headers, "X-RateLimit-Remaining") == "0"
            or _hget(err.headers, "Retry-After") is not None
        )

    def get(self, path, params=None):
        """GET a REST path. Returns parsed JSON, or None for 404."""
        url = API + path
        if params:
            url += "?" + urllib.parse.urlencode(params)
        attempt = 0
        while True:
            attempt += 1
            self.calls += 1
            request = urllib.request.Request(url, headers=self._headers())
            try:
                with self._open(request, timeout=30) as response:
                    self._track(response.headers)
                    return json.loads(response.read().decode("utf-8"))
            except urllib.error.HTTPError as err:
                self._track(err.headers)
                if err.code == 404:
                    return None
                if err.code in (403, 429) and self._is_rate_limited(err):
                    wait = self._wait_seconds(err.headers)
                    if wait > self.max_wait or attempt > self.max_retries:
                        raise RateLimited(f"rate limit on {path}; need ~{wait}s wait")
                    log.warning("GitHub rate limit; sleeping %ss", wait)
                    self._sleep(wait)
                    continue
                if err.code >= 500 and attempt <= self.max_retries:
                    log.warning("GitHub HTTP %s on %s; retry %s", err.code, path, attempt)
                    self._sleep(min(60, 2 ** attempt))
                    continue
                raise GitHubError(f"HTTP {err.code} on {path}") from None
            except urllib.error.URLError as err:
                if attempt <= self.max_retries:
                    log.warning("Network error on %s; retry %s", path, attempt)
                    self._sleep(min(60, 2 ** attempt))
                    continue
                raise GitHubError(f"network error on {path}: {type(err.reason).__name__}") from None

    def search_repositories(self, query, sort="stars", per_page=50, page=1):
        """One page of repository search. GitHub returns at most 1000 results per query."""
        data = self.get(
            "/search/repositories",
            {"q": query, "sort": sort, "order": "desc", "per_page": min(per_page, 100), "page": page},
        )
        return (data or {}).get("items", [])

    def license(self, full_name):
        """Return the SPDX id GitHub detected (e.g. 'MIT'), 'NOASSERTION', or None."""
        data = self.get(f"/repos/{full_name}/license")
        if not data:
            return None
        return (data.get("license") or {}).get("spdx_id")

    def readme(self, full_name, max_chars=60000):
        data = self.get(f"/repos/{full_name}/readme")
        if not data or data.get("encoding") != "base64":
            return ""
        raw = base64.b64decode(data.get("content", "")).decode("utf-8", errors="ignore")
        return raw[:max_chars]

    def file(self, full_name, path, max_chars=60000):
        """Read one file from the default branch. Returns '' if missing or not a text file."""
        data = self.get(f"/repos/{full_name}/contents/{urllib.parse.quote(path, safe='/')}")
        if not data or data.get("encoding") != "base64":
            return ""
        raw = base64.b64decode(data.get("content", "")).decode("utf-8", errors="ignore")
        return raw[:max_chars]

    def tree_info(self, full_name, branch="main"):
        """File tree in one call. Returns {"paths": [...], "truncated": bool}.

        GitHub sets truncated=true for very large repos; the paths are then incomplete.
        """
        data = self.get(f"/repos/{full_name}/git/trees/{urllib.parse.quote(branch, safe='')}", {"recursive": "1"})
        if not data:
            return {"paths": [], "truncated": False, "available": False}
        paths = [t["path"] for t in data.get("tree", []) if t.get("type") == "blob" and "path" in t]
        return {"paths": paths, "truncated": bool(data.get("truncated")), "available": True}

    def root_listing(self, full_name, branch="main"):
        """Top-level file names only (fallback when the recursive tree is truncated)."""
        data = self.get(f"/repos/{full_name}/contents", {"ref": branch})
        if not isinstance(data, list):
            return []
        return [e["path"] for e in data if e.get("type") == "file" and "path" in e]
