"""
Talk to NVD API. Rate-limited; no key needed but set NVD_API_KEY for higher limit.
"""
import os
import time
import requests

from config import NVD_BASE, RATE_LIMIT_DELAY, API_KEY_ENV


def fetch_cves(keyword, start=0):
    """One page of CVEs for a given keyword (e.g. package name)."""
    params = {"keywordSearch": keyword, "startIndex": start}
    key = os.environ.get(API_KEY_ENV)
    if key:
        params["apiKey"] = key
    r = requests.get(NVD_BASE, params=params, timeout=30)
    r.raise_for_status()
    return r.json()


def cves_for_package(package_name, version=None, max_results=50):
    """
    Get CVEs that mention this package. Version is optional filter
    (we only do simple string match in descriptions for now).
    """
    seen = set()
    out = []
    start = 0
    page_size = 20

    while len(out) < max_results:
        data = fetch_cves(package_name, start)
        vulns = data.get("vulnerabilities") or []
        if not vulns:
            break
        for v in vulns:
            cve = v.get("cve") or {}
            cve_id = cve.get("id")
            if not cve_id or cve_id in seen:
                continue
            seen.add(cve_id)
            # grab metrics if present (cvss v3)
            metrics = (cve.get("metrics") or {}).get("cvssMetricV31")
            if not metrics:
                metrics = (cve.get("metrics") or {}).get("cvssMetricV30")
            severity = "UNKNOWN"
            if metrics:
                try:
                    severity = (metrics[0].get("cvssData") or {}).get("baseSeverity") or severity
                except (IndexError, TypeError):
                    pass
            desc = ""
            for d in (cve.get("descriptions") or []):
                if (d.get("lang") or "").lower() == "en":
                    desc = (d.get("value") or "")[:500]
                    break
            out.append({
                "id": cve_id,
                "severity": severity,
                "description": desc,
            })
            if len(out) >= max_results:
                break
        start += page_size
        if len(vulns) < page_size:
            break
        time.sleep(RATE_LIMIT_DELAY)

    return out
