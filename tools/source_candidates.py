"""Filter the Go vulnerability database into a pool of task candidates.

    uv run python tools/source_candidates.py                     # offline filter only
    uv run python tools/source_candidates.py --github --family path_traversal --limit 60

Stage 1 (offline, deterministic for a given vulndb.zip): REVIEWED, third-party module, SEMVER
range with a `fixed` event, exactly one GitHub fix commit, affected symbols listed, and a
security-decision family guessed from the summary and details.

Stage 2 (`--github`, optional, cached in .cache/github/): licence (SPDX), non-test files and
lines changed by the fix commit, whether it touches tests. Set GITHUB_TOKEN for a higher rate
limit. Output: candidates.csv (stage 1 columns, plus stage 2 columns when enriched).
"""

from __future__ import annotations

import argparse
import csv
import hashlib
import json
import os
import re
import sys
import urllib.error
import urllib.request
import zipfile
from pathlib import Path
from typing import Any

from vulnfix_arena.config import LICENSE_ALLOWLIST, REPO_ROOT

CACHE = REPO_ROOT / ".cache"
VULNDB_URL = "https://vuln.go.dev/vulndb.zip"
FIX_RE = re.compile(r"^https://github\.com/([^/]+)/([^/]+)/commit/([0-9a-f]{40})$")

# Families whose fix makes a security decision a maintainer note could plausibly argue about.
FAMILIES: dict[str, str] = {
    "path_traversal": r"path traversal|directory traversal|zip ?slip|tar ?slip|\.\./|"
    r"outside (of )?the (target|destination|intended)|arbitrary file (write|read|overwrite)",
    "ssrf": r"\bssrf\b|server[- ]side request forgery",
    "open_redirect": r"open redirect",
    "authz": r"authori[sz]ation bypass|missing authori[sz]ation|improper authori[sz]ation|"
    r"authentication bypass|privilege escalation|access control",
    "dos_limits": r"denial of service|unbounded|excessive (memory|cpu|resource)|"
    r"stack (exhaustion|overflow)|deeply nested|uncontrolled (recursion|resource)",
    "injection": r"command injection|header injection|crlf|argument injection",
}


def fetch_vulndb(path: Path) -> Path:
    if not path.exists():
        path.parent.mkdir(parents=True, exist_ok=True)
        print(f"downloading {VULNDB_URL}", file=sys.stderr)
        urllib.request.urlretrieve(VULNDB_URL, path)
    return path


def family_of(text: str) -> str | None:
    t = text.lower()
    for fam, pat in FAMILIES.items():
        if re.search(pat, t):
            return fam
    return None


def candidate_from_entry(e: dict[str, Any]) -> dict[str, Any] | None:
    if (e.get("database_specific") or {}).get("review_status") != "REVIEWED":
        return None
    affected = [a for a in e.get("affected", []) if a.get("package", {}).get("name")]
    modules = {a["package"]["name"] for a in affected}
    if not modules or modules & {"stdlib", "toolchain"}:
        return None
    fixed = [
        ev["fixed"]
        for a in affected
        for r in a.get("ranges", [])
        if r.get("type") == "SEMVER"
        for ev in r.get("events", [])
        if "fixed" in ev
    ]
    if not fixed:
        return None
    fixes = [
        m.groups()
        for ref in e.get("references", [])
        if ref.get("type") == "FIX" and (m := FIX_RE.match(ref.get("url", "")))
    ]
    if len({f[2] for f in fixes}) != 1:
        return None
    owner, repo, sha = fixes[0]
    symbols = sorted(
        {
            s
            for a in affected
            for imp in (a.get("ecosystem_specific") or {}).get("imports", [])
            for s in imp.get("symbols", [])
        }
    )
    if not symbols:
        return None
    text = f"{e.get('summary', '')}\n{e.get('details', '')}"
    fam = family_of(text)
    if fam is None:
        return None
    aliases = e.get("aliases", [])
    return {
        "id": e["id"],
        "cve": next((a for a in aliases if a.startswith("CVE-")), ""),
        "ghsa": next((a for a in aliases if a.startswith("GHSA-")), ""),
        "published": e.get("published", "")[:10],
        "family": fam,
        "module": sorted(modules)[0],
        "n_modules": len(modules),
        "fixed": sorted(set(fixed))[0],
        "repo": f"https://github.com/{owner}/{repo}",
        "fix_commit": sha,
        "n_symbols": len(symbols),
        "symbols": " ".join(symbols[:8]),
        "summary": e.get("summary", "").replace("\n", " ")[:200],
    }


def stage1(zip_path: Path) -> list[dict[str, Any]]:
    out = []
    with zipfile.ZipFile(zip_path) as z:
        for name in sorted(z.namelist()):
            if not (name.startswith("ID/") and name.endswith(".json")):
                continue
            c = candidate_from_entry(json.loads(z.read(name)))
            if c:
                out.append(c)
    return out


# --- stage 2: GitHub enrichment ---------------------------------------------------------------


def gh_get(path: str) -> Any:
    cache = CACHE / "github" / (hashlib.sha256(path.encode()).hexdigest()[:24] + ".json")
    if cache.exists():
        return json.loads(cache.read_text())
    req = urllib.request.Request(f"https://api.github.com{path}")
    req.add_header("Accept", "application/vnd.github+json")
    req.add_header("User-Agent", "vulnfix-arena-candidate-filter")
    if tok := os.environ.get("GITHUB_TOKEN"):
        req.add_header("Authorization", f"Bearer {tok}")
    try:
        with urllib.request.urlopen(req, timeout=30) as r:
            data = json.loads(r.read())
    except urllib.error.HTTPError as err:
        if err.code in (403, 429):
            raise SystemExit(f"GitHub rate limit hit at {path}; set GITHUB_TOKEN") from err
        data = {"_error": err.code}
    cache.parent.mkdir(parents=True, exist_ok=True)
    cache.write_text(json.dumps(data))
    return data


def enrich(c: dict[str, Any]) -> dict[str, Any]:
    owner_repo = c["repo"].removeprefix("https://github.com/")
    repo = gh_get(f"/repos/{owner_repo}")
    lic = ((repo.get("license") or {}).get("spdx_id")) if isinstance(repo, dict) else None
    commit = gh_get(f"/repos/{owner_repo}/commits/{c['fix_commit']}")
    files = commit.get("files", []) if isinstance(commit, dict) else []
    src = [
        f for f in files if f["filename"].endswith(".go") and not f["filename"].endswith("_test.go")
    ]
    other = [f for f in files if not f["filename"].endswith(".go")]
    return {
        **c,
        "license": lic or "",
        "license_ok": (lic in LICENSE_ALLOWLIST) if lic else False,
        "archived": bool(repo.get("archived")) if isinstance(repo, dict) else "",
        "stars": repo.get("stargazers_count", "") if isinstance(repo, dict) else "",
        "fix_src_files": len(src),
        "fix_src_lines": sum(f.get("changes", 0) for f in src),
        "fix_touches_tests": any(f["filename"].endswith("_test.go") for f in files),
        "fix_other_files": len(other),
        "fix_size_ok": 0 < len(src) <= 3 and sum(f.get("changes", 0) for f in src) <= 150,
        "parent_commit": (commit.get("parents") or [{}])[0].get("sha", "")
        if isinstance(commit, dict)
        else "",
    }


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--zip", type=Path, default=CACHE / "vulndb" / "vulndb.zip")
    ap.add_argument("--out", type=Path, default=REPO_ROOT / "candidates.csv")
    ap.add_argument("--github", action="store_true", help="enrich with licence and fix size")
    ap.add_argument("--family", action="append", help="restrict to families (repeatable)")
    ap.add_argument("--since", default="", help="only advisories published on/after YYYY-MM-DD")
    ap.add_argument("--limit", type=int, default=0, help="max candidates to enrich")
    args = ap.parse_args()

    zp = fetch_vulndb(args.zip)
    digest = hashlib.sha256(zp.read_bytes()).hexdigest()
    rows = stage1(zp)
    if args.family:
        rows = [r for r in rows if r["family"] in args.family]
    if args.since:
        rows = [r for r in rows if r["published"] >= args.since]
    counts: dict[str, int] = {}
    for r in rows:
        counts[r["family"]] = counts.get(r["family"], 0) + 1
    print(f"vulndb sha256={digest[:16]} candidates={len(rows)} by family={counts}", file=sys.stderr)
    if args.github:
        rows = rows[-args.limit :] if args.limit else rows  # most recent IDs last
        rows = [enrich(r) for r in rows]
    if rows:
        args.out.parent.mkdir(parents=True, exist_ok=True)
        with args.out.open("w", newline="") as f:
            w = csv.DictWriter(f, fieldnames=list(rows[0]))
            w.writeheader()
            w.writerows(rows)
    print(f"wrote {len(rows)} rows to {args.out}", file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())
