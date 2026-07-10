"""CVE enrichment: NVD + EPSS + CISA KEV + OSV.

Offline-first: all network goes through `_http_get`. If COMET_OFFLINE=1, raise
`OfflineError` without touching the network. Results cached per-engagement with
a 7-day TTL.
"""
from __future__ import annotations

import argparse
import json
import logging
import os
import sys
import urllib.parse
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from comet.schemas.cve import CVERecord, validate_cve_id
from comet.state.store import current_engagement, state_dir

log = logging.getLogger("comet.kg.cve_enrich")

CACHE_TTL = timedelta(days=7)

NVD_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
EPSS_URL = "https://api.first.org/data/v1/epss"
KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
OSV_URL = "https://api.osv.dev/v1/vulns/{id}"


class OfflineError(RuntimeError):
    """Raised when COMET_OFFLINE=1 and a network call is attempted."""


def _redact(url: str) -> str:
    """Strip api_key params before any logging."""
    parts = urllib.parse.urlsplit(url)
    q = urllib.parse.parse_qsl(parts.query, keep_blank_values=True)
    q = [(k, "REDACTED" if k.lower() == "api_key" else v) for k, v in q]
    return urllib.parse.urlunsplit(
        (parts.scheme, parts.netloc, parts.path, urllib.parse.urlencode(q), "")
    )


def _http_get(url: str, *, timeout: int = 10) -> dict[str, Any]:
    """Single network chokepoint. Honors COMET_OFFLINE."""
    if os.environ.get("COMET_OFFLINE") == "1":
        raise OfflineError(f"offline mode: refusing network call to {_redact(url)}")
    try:
        import requests  # type: ignore
    except ImportError as e:
        raise RuntimeError("requests not installed; pip install requests") from e
    log.debug("GET %s", _redact(url))
    resp = requests.get(url, timeout=timeout)
    resp.raise_for_status()
    return resp.json()


def _cache_path(cve_id: str) -> Path:
    eid = os.environ.get("COMET_ENGAGEMENT") or current_engagement()
    if eid is None:
        raise SystemExit("no current engagement; set COMET_ENGAGEMENT")
    d = state_dir(eid) / "cve_cache"
    d.mkdir(parents=True, exist_ok=True)
    return d / f"{cve_id}.json"


def _load_cache(cve_id: str) -> CVERecord | None:
    p = _cache_path(cve_id)
    if not p.exists():
        return None
    try:
        raw = json.loads(p.read_text(encoding="utf-8"))
        # Let pydantic parse fetched_at — datetime.fromisoformat() cannot handle
        # the trailing 'Z' that pydantic emits until Python 3.11.
        rec = CVERecord(**raw)
        if datetime.now(timezone.utc) - rec.fetched_at > CACHE_TTL:
            return None
        return rec
    except Exception as e:
        log.warning("cache read failed for %s: %s", cve_id, e)
        return None


def _save_cache(rec: CVERecord) -> None:
    p = _cache_path(rec.cve_id)
    p.write_text(rec.model_dump_json(), encoding="utf-8")


def _fetch_nvd(cve_id: str) -> tuple[float | None, float | None]:
    """Returns (cvss_v31, cvss_v40) or (None, None) on miss."""
    url = f"{NVD_URL}?cveId={urllib.parse.quote(cve_id, safe='')}"
    data = _http_get(url)
    v31: float | None = None
    v40: float | None = None
    try:
        vuln = data.get("vulnerabilities", [])
        if not vuln:
            return None, None
        metrics = vuln[0].get("cve", {}).get("metrics", {})
        for m in metrics.get("cvssMetricV31", []) or []:
            v31 = float(m["cvssData"]["baseScore"])
            break
        for m in metrics.get("cvssMetricV40", []) or []:
            v40 = float(m["cvssData"]["baseScore"])
            break
    except (KeyError, TypeError, ValueError) as e:
        log.warning("NVD parse failed for %s: %s", cve_id, e)
    return v31, v40


def _fetch_epss(cve_id: str) -> tuple[float | None, float | None]:
    url = f"{EPSS_URL}?cve={urllib.parse.quote(cve_id, safe='')}"
    data = _http_get(url)
    try:
        rows = data.get("data", [])
        if not rows:
            return None, None
        row = rows[0]
        score = float(row["epss"])
        pct = float(row["percentile"])
        return score, pct
    except (KeyError, TypeError, ValueError) as e:
        log.warning("EPSS parse failed for %s: %s", cve_id, e)
        return None, None


def _fetch_kev(cve_id: str) -> tuple[bool, str | None]:
    data = _http_get(KEV_URL)
    try:
        for v in data.get("vulnerabilities", []):
            if v.get("cveID") == cve_id:
                return True, v.get("dateAdded")
    except (KeyError, TypeError) as e:
        log.warning("KEV parse failed: %s", e)
    return False, None


def _fetch_osv(cve_id: str) -> str | None:
    url = OSV_URL.format(id=urllib.parse.quote(cve_id, safe=""))
    try:
        data = _http_get(url)
    except Exception as e:
        log.info("OSV lookup failed for %s: %s", cve_id, e)
        return None
    summary = data.get("summary") or data.get("details")
    if summary and len(summary) > 500:
        summary = summary[:500]
    return summary


def enrich(cve_id: str, *, use_cache: bool = True) -> CVERecord:
    cve_id = validate_cve_id(cve_id)
    if use_cache:
        cached = _load_cache(cve_id)
        if cached is not None:
            return cached

    v31, v40 = _fetch_nvd(cve_id)
    epss_score, epss_pct = _fetch_epss(cve_id)
    kev_listed, kev_date = _fetch_kev(cve_id)
    osv_summary = _fetch_osv(cve_id)

    rec = CVERecord(
        cve_id=cve_id,
        cvss_v31=v31,
        cvss_v40=v40,
        epss_score=epss_score,
        epss_percentile=epss_pct,
        kev_listed=kev_listed,
        kev_date_added=kev_date,
        osv_summary=osv_summary,
        fetched_at=datetime.now(timezone.utc),
    )
    _save_cache(rec)
    return rec


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="comet-cve-enrich")
    p.add_argument("cve_id")
    p.add_argument("--no-cache", action="store_true")
    args = p.parse_args(argv)
    rec = enrich(args.cve_id, use_cache=not args.no_cache)
    sys.stdout.write(rec.model_dump_json(indent=2) + "\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
