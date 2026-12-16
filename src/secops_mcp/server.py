from __future__ import annotations

import asyncio
import csv
from datetime import date, timedelta
import functools
import io
import json
import os
import re
import time
from typing import Any

import httpx
from mcp.server.mcpserver import MCPServer
from mcp.types import ToolAnnotations

from secops_mcp import __version__

CISA_KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
NVD_CVE_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
SEC_EFTS_URL = "https://efts.sec.gov/LATEST/search-index"
DOH_URL = "https://cloudflare-dns.com/dns-query"
OFAC_CSL_URL = "https://data.trade.gov/downloadable_consolidated_screening_list/v1/consolidated.csv"
OFAC_SDN_SOURCE = "Specially Designated Nationals (SDN) - Treasury Department"

DEFAULT_UA = "secops-mcp-server/0.1.0 (+https://github.com/bergvictor/secops-mcp-server)"
DEFAULT_SEC_UA = "secops-mcp-server victor.berg@vimplement.com"

KEV_TTL_SECONDS = 900
OFAC_TTL_SECONDS = 1800
MAX_LIMIT = 50
MAX_DAYS_BACK = 3650
VALID_SEVERITIES = frozenset({"LOW", "MEDIUM", "HIGH", "CRITICAL"})

CVE_RE = re.compile(r"^CVE-\d{4}-\d{4,}$", re.IGNORECASE)
DOMAIN_RE = re.compile(
    r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$"
)
TXT_CHUNK_RE = re.compile(r'"((?:\\.|[^"\\])*)"')
SPF_ALL_RE = re.compile(r"(?:^|\s)([+\-~?])?all(?:\s|$)")
CRYPTO_ID_RE = re.compile(r"Digital Currency Address\s*-\s*([A-Za-z0-9]+)\s*,\s*([^;,\s]+)")

MAIL_PROVIDERS = (
    ("google.com", "Google Workspace"),
    ("googlemail.com", "Google Workspace"),
    ("outlook.com", "Microsoft 365"),
    ("microsoft.com", "Microsoft 365"),
    ("pphosted.com", "Proofpoint"),
    ("mimecast.com", "Mimecast"),
    ("protonmail.ch", "Proton Mail"),
    ("messagingengine.com", "Fastmail"),
    ("zoho.com", "Zoho Mail"),
    ("zoho.eu", "Zoho Mail"),
    ("amazonses.com", "Amazon SES"),
    ("awsapps.com", "Amazon WorkMail"),
    ("mx.cloudflare.net", "Cloudflare Email Routing"),
    ("barracudanetworks.com", "Barracuda"),
    ("iphmx.com", "Cisco Secure Email"),
    ("messagelabs.com", "Broadcom Email Security"),
)

READ_ONLY = ToolAnnotations(
    readOnlyHint=True,
    destructiveHint=False,
    idempotentHint=True,
    openWorldHint=True,
)

mcp = MCPServer("secops-mcp-server", version=__version__)
_cache: dict[str, tuple[float, Any]] = {}


def _json(data: dict[str, Any]) -> str:
    return json.dumps(data, ensure_ascii=False, separators=(",", ":"))


def _clamp(value: int, low: int, high: int) -> int:
    return max(low, min(high, value))


def _split_field(value: str | None, sep: str = ";") -> list[str]:
    if not value:
        return []
    return [part.strip() for part in value.split(sep) if part.strip()]


def _handle_http_errors(fn: Any) -> Any:
    @functools.wraps(fn)
    async def wrapper(*args: Any, **kwargs: Any) -> str:
        try:
            return await fn(*args, **kwargs)
        except httpx.HTTPStatusError as exc:
            return _json({"error": f"Upstream returned HTTP {exc.response.status_code}."})
        except httpx.RequestError as exc:
            return _json({"error": f"Network request failed: {type(exc).__name__}."})

    return wrapper


async def _http_get(
    url: str,
    *,
    params: dict[str, Any] | None = None,
    headers: dict[str, str] | None = None,
    timeout: float = 20.0,
) -> httpx.Response:
    req_headers = {"User-Agent": DEFAULT_UA}
    if headers:
        req_headers.update(headers)
    async with httpx.AsyncClient(timeout=timeout, follow_redirects=True) as client:
        response = await client.get(url, params=params, headers=req_headers)
        response.raise_for_status()
        return response


async def _cached(key: str, ttl: int, loader: Any) -> Any:
    now = time.monotonic()
    hit = _cache.get(key)
    if hit and now < hit[0]:
        return hit[1]
    value = await loader()
    _cache[key] = (now + ttl, value)
    return value


async def _load_kev() -> dict[str, Any]:
    resp = await _http_get(CISA_KEV_URL, timeout=25.0)
    return resp.json()


async def _load_ofac_sdn() -> list[dict[str, Any]]:
    resp = await _http_get(OFAC_CSL_URL, timeout=45.0)
    text = resp.content.decode("utf-8-sig", errors="replace")
    entries: list[dict[str, Any]] = []
    for row in csv.DictReader(io.StringIO(text)):
        if row.get("source") != OFAC_SDN_SOURCE:
            continue
        name = (row.get("name") or "").strip()
        alt_names = _split_field(row.get("alt_names"))
        programs = [p.strip() for p in re.split(r"[;,]", row.get("programs") or "") if p.strip()]
        ids_raw = row.get("ids") or ""
        crypto = [
            {"currency": cur.upper(), "address": addr.strip()}
            for cur, addr in CRYPTO_ID_RE.findall(ids_raw)
        ]
        entity_number = (row.get("entity_number") or "").strip()
        remarks = (row.get("remarks") or "").strip()
        searchable = "\n".join(
            [name, entity_number, " ".join(alt_names), ids_raw, remarks]
        ).lower()
        entries.append(
            {
                "entity_number": entity_number,
                "name": name,
                "type": (row.get("type") or "").strip(),
                "programs": programs,
                "programs_lower": [p.lower() for p in programs],
                "alt_names": alt_names,
                "addresses": _split_field(row.get("addresses")),
                "remarks": remarks,
                "crypto_addresses": crypto,
                "crypto_lower": {c["address"].lower() for c in crypto},
                "searchable": searchable,
            }
        )
    return entries


@mcp.tool(annotations=READ_ONLY)
@_handle_http_errors
async def search_cisa_kev(
    query: str = "",
    vendor: str = "",
    product: str = "",
    ransomware_only: bool = False,
    limit: int = 10,
) -> str:
    """Search CISA's Known Exploited Vulnerabilities (KEV) catalog."""
    cap = _clamp(limit, 1, MAX_LIMIT)
    data = await _cached("kev", KEV_TTL_SECONDS, _load_kev)
    q = query.strip().lower()
    v_filter = vendor.strip().lower()
    p_filter = product.strip().lower()

    matches: list[dict[str, Any]] = []
    for item in data.get("vulnerabilities", []):
        if v_filter and v_filter not in (item.get("vendorProject") or "").lower():
            continue
        if p_filter and p_filter not in (item.get("product") or "").lower():
            continue
        if ransomware_only and item.get("knownRansomwareCampaignUse") != "Known":
            continue
        if q:
            cwes = " ".join(item.get("cwes") or [])
            haystack = " ".join(
                (
                    item.get("cveID") or "",
                    item.get("vendorProject") or "",
                    item.get("product") or "",
                    item.get("vulnerabilityName") or "",
                    item.get("shortDescription") or "",
                    cwes,
                )
            ).lower()
            if q not in haystack:
                continue
        matches.append(item)

    matches.sort(key=lambda x: x.get("dateAdded") or "", reverse=True)
    results = [
        {
            "cve_id": m.get("cveID"),
            "vendor": m.get("vendorProject"),
            "product": m.get("product"),
            "name": m.get("vulnerabilityName"),
            "date_added": m.get("dateAdded"),
            "due_date": m.get("dueDate"),
            "ransomware_use": m.get("knownRansomwareCampaignUse"),
            "required_action": m.get("requiredAction"),
            "description": m.get("shortDescription"),
            "cwes": m.get("cwes") or [],
        }
        for m in matches[:cap]
    ]
    return _json(
        {
            "source": "CISA KEV",
            "catalog_version": data.get("catalogVersion"),
            "date_released": data.get("dateReleased"),
            "total_matches": len(matches),
            "returned": len(results),
            "results": results,
        }
    )


def _extract_cvss(metrics: dict[str, Any]) -> dict[str, Any] | None:
    for key in ("cvssMetricV40", "cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
        entries = metrics.get(key)
        if not entries:
            continue
        chosen = next((e for e in entries if e.get("type") == "Primary"), entries[0])
        cvss = chosen.get("cvssData") or {}
        return {
            "version": cvss.get("version"),
            "score": cvss.get("baseScore"),
            "severity": cvss.get("baseSeverity") or chosen.get("baseSeverity"),
            "vector": cvss.get("vectorString"),
        }
    return None


@mcp.tool(annotations=READ_ONLY)
@_handle_http_errors
async def search_nvd_cves(
    cve_id: str = "",
    keyword: str = "",
    severity: str = "",
    limit: int = 10,
) -> str:
    """Query NIST NVD CVE 2.0 by CVE ID, keyword, or CVSS v3 severity."""
    cap = _clamp(limit, 1, MAX_LIMIT)
    cid = cve_id.strip().upper()
    kw = keyword.strip()
    sev = severity.strip().upper()

    if not (cid or kw or sev):
        return _json({"error": "Provide at least one of cve_id, keyword, or severity."})

    params: dict[str, Any] = {}
    if cid:
        if not CVE_RE.match(cid):
            return _json({"error": "Invalid cve_id format. Expected CVE-YYYY-NNNN."})
        params["cveId"] = cid
    else:
        if kw:
            params["keywordSearch"] = kw
        if sev:
            if sev not in VALID_SEVERITIES:
                return _json({"error": f"severity must be one of {sorted(VALID_SEVERITIES)}."})
            params["cvssV3Severity"] = sev
        params["resultsPerPage"] = cap

    headers: dict[str, str] = {}
    api_key = os.getenv("NVD_API_KEY", "").strip()
    if api_key:
        headers["apiKey"] = api_key

    try:
        resp = await _http_get(NVD_CVE_URL, params=params, headers=headers, timeout=25.0)
    except httpx.HTTPStatusError as exc:
        if exc.response.status_code == 404 and cid:
            return _json({"source": "NIST NVD CVE 2.0", "total_results": 0, "returned": 0, "results": []})
        raise

    data = resp.json()
    results: list[dict[str, Any]] = []
    for item in data.get("vulnerabilities", [])[:cap]:
        cve = item.get("cve") or {}
        descs = cve.get("descriptions") or []
        desc = next((d.get("value") for d in descs if d.get("lang") == "en"), "")
        cwes = [
            d.get("value")
            for w in cve.get("weaknesses") or []
            for d in w.get("description") or []
            if d.get("lang") == "en" and d.get("value", "").startswith("CWE-")
        ]
        refs = [r.get("url") for r in (cve.get("references") or [])[:5] if r.get("url")]
        results.append(
            {
                "cve_id": cve.get("id"),
                "published": cve.get("published"),
                "last_modified": cve.get("lastModified"),
                "status": cve.get("vulnStatus"),
                "cvss": _extract_cvss(cve.get("metrics") or {}),
                "cwes": list(dict.fromkeys(cwes)),
                "description": desc,
                "references": refs,
            }
        )

    return _json(
        {
            "source": "NIST NVD CVE 2.0",
            "total_results": data.get("totalResults", len(results)),
            "returned": len(results),
            "results": results,
        }
    )


def _sec_filing_url(hit_id: str, cik: str, adsh: str) -> str:
    cik_num = cik.lstrip("0") or cik
    adsh_nodash = adsh.replace("-", "")
    if ":" in hit_id:
        doc = hit_id.split(":", 1)[1]
        return f"https://www.sec.gov/Archives/edgar/data/{cik_num}/{adsh_nodash}/{doc}"
    return f"https://www.sec.gov/Archives/edgar/data/{cik_num}/{adsh_nodash}/"


@mcp.tool(annotations=READ_ONLY)
@_handle_http_errors
async def search_sec_cyber_disclosures(
    query: str = "",
    days_back: int = 90,
    limit: int = 10,
) -> str:
    """Search SEC Form 8-K Item 1.05 material cybersecurity incident filings."""
    cap = _clamp(limit, 1, MAX_LIMIT)
    window = _clamp(days_back, 1, MAX_DAYS_BACK)
    end_dt = date.today().isoformat()
    start_dt = (date.today() - timedelta(days=window)).isoformat()
    q = f'"Item 1.05" {query.strip()}' if query.strip() else '"Item 1.05"'

    sec_ua = os.getenv("SEC_USER_AGENT", "").strip() or DEFAULT_SEC_UA
    resp = await _http_get(
        SEC_EFTS_URL,
        params={
            "q": q,
            "dateRange": "custom",
            "startdt": start_dt,
            "enddt": end_dt,
            "forms": "8-K",
        },
        headers={"User-Agent": sec_ua, "Accept": "application/json"},
        timeout=25.0,
    )
    hits = resp.json().get("hits", {}).get("hits", [])

    seen: set[str] = set()
    filings: list[dict[str, Any]] = []
    for hit in hits:
        src = hit.get("_source") or {}
        items = src.get("items") or []
        if "1.05" not in items:
            continue
        adsh = src.get("adsh") or ""
        if adsh in seen:
            continue
        if adsh:
            seen.add(adsh)
        ciks = src.get("ciks") or []
        cik = ciks[0] if ciks else ""
        names = src.get("display_names") or []
        locations = src.get("biz_locations") or []
        sics = src.get("sics") or []
        filings.append(
            {
                "company": names[0] if names else "",
                "cik": cik,
                "form": src.get("form"),
                "items": items,
                "file_date": src.get("file_date"),
                "period_ending": src.get("period_ending"),
                "accession_number": adsh,
                "location": locations[0] if locations else "",
                "sic": sics[0] if sics else "",
                "url": _sec_filing_url(hit.get("_id") or "", cik, adsh) if cik and adsh else "",
            }
        )

    filings.sort(key=lambda x: x.get("file_date") or "", reverse=True)
    return _json(
        {
            "source": "SEC EDGAR EFTS",
            "date_range": {"start": start_dt, "end": end_dt},
            "total_matches": len(filings),
            "returned": min(len(filings), cap),
            "results": filings[:cap],
        }
    )


def _normalize_domain(raw: str) -> str:
    value = raw.strip().lower()
    value = re.sub(r"^https?://", "", value)
    value = value.split("/", 1)[0].split("?", 1)[0].rstrip(".")
    return value


def _unwrap_txt(raw: str) -> str:
    chunks = TXT_CHUNK_RE.findall(raw)
    if chunks:
        return "".join(chunks).replace('\\"', '"')
    return raw.strip('"')


def _detect_provider(hosts: list[str]) -> str:
    if not hosts:
        return "none"
    if hosts == ["."]:
        return "none (null MX)"
    for host in hosts:
        for suffix, label in MAIL_PROVIDERS:
            if host == suffix or host.endswith(f".{suffix}"):
                return label
    return "unknown"


@mcp.tool(annotations=READ_ONLY)
@_handle_http_errors
async def check_domain_email_security(domain: str) -> str:
    """Inspect a domain's MX, SPF, and DMARC records via Cloudflare DNS-over-HTTPS."""
    host = _normalize_domain(domain)
    if not DOMAIN_RE.match(host):
        return _json({"error": "Invalid domain name."})

    headers = {"Accept": "application/dns-json"}
    mx_resp, txt_resp, dmarc_resp = await asyncio.gather(
        _http_get(DOH_URL, params={"name": host, "type": "MX"}, headers=headers, timeout=15.0),
        _http_get(DOH_URL, params={"name": host, "type": "TXT"}, headers=headers, timeout=15.0),
        _http_get(DOH_URL, params={"name": f"_dmarc.{host}", "type": "TXT"}, headers=headers, timeout=15.0),
    )
    mx_json, txt_json, dmarc_json = mx_resp.json(), txt_resp.json(), dmarc_resp.json()
    if mx_json.get("Status") == 3 and txt_json.get("Status") == 3:
        return _json({"domain": host, "error": "Domain does not exist (NXDOMAIN)."})

    mx_records: list[dict[str, Any]] = []
    for ans in mx_json.get("Answer") or []:
        if ans.get("type") != 15:
            continue
        parts = (ans.get("data") or "").split(None, 1)
        if len(parts) == 2 and parts[0].isdigit():
            mx_host = "." if parts[1].strip() == "." else parts[1].strip().rstrip(".").lower()
            mx_records.append({"priority": int(parts[0]), "host": mx_host})
    mx_records.sort(key=lambda r: (r["priority"], r["host"]))

    txt_values = [_unwrap_txt(a.get("data") or "") for a in txt_json.get("Answer") or [] if a.get("type") == 16]
    spf_records = [t for t in txt_values if t.lower().startswith("v=spf1")]
    spf_record = spf_records[0] if spf_records else None
    spf_all = None
    if spf_record:
        match = SPF_ALL_RE.search(spf_record)
        if match:
            spf_all = f"{match.group(1) or '+'}all"
        elif "redirect=" in spf_record.lower():
            spf_all = "redirect"

    dmarc_values = [_unwrap_txt(a.get("data") or "") for a in dmarc_json.get("Answer") or [] if a.get("type") == 16]
    dmarc_records = [t for t in dmarc_values if t.lower().startswith("v=dmarc1")]
    dmarc_record = dmarc_records[0] if dmarc_records else None
    dmarc_tags: dict[str, str] = {}
    if dmarc_record:
        for part in dmarc_record.split(";"):
            if "=" in part:
                k, v = part.split("=", 1)
                dmarc_tags[k.strip().lower()] = v.strip()

    policy = dmarc_tags.get("p", "").lower() or None
    pct_raw = dmarc_tags.get("pct", "100")
    pct = _clamp(int(pct_raw), 0, 100) if pct_raw.isdigit() else 100

    issues: list[str] = []
    high_risk = False
    medium_risk = False

    if not spf_records:
        issues.append("Missing SPF record.")
        high_risk = True
    elif len(spf_records) > 1:
        issues.append(f"Multiple SPF records found ({len(spf_records)}); RFC 7208 permits one.")
        high_risk = True
    elif spf_all in ("+all", "?all"):
        issues.append(f"Permissive SPF qualifier ({spf_all}).")
        high_risk = True
    elif spf_all is None:
        issues.append("SPF record lacks an explicit all mechanism or redirect.")
        medium_risk = True
    elif spf_all == "~all":
        issues.append("SPF uses softfail (~all) rather than hardfail (-all).")
        medium_risk = True

    if not dmarc_records:
        issues.append("Missing DMARC record.")
        high_risk = True
    elif len(dmarc_records) > 1:
        issues.append(f"Multiple DMARC records found ({len(dmarc_records)}).")
        high_risk = True
    elif policy == "none" or policy is None:
        issues.append("DMARC policy is not enforced (p=none).")
        high_risk = True
    elif policy == "quarantine":
        issues.append("DMARC policy is quarantine rather than reject.")
        medium_risk = True

    if dmarc_records and pct < 100:
        issues.append(f"DMARC applies to only {pct}% of messages (pct={pct}).")
        medium_risk = True

    risk = "high" if high_risk else ("medium" if medium_risk else "low")
    return _json(
        {
            "source": "Cloudflare DNS-over-HTTPS",
            "domain": host,
            "mail_provider": _detect_provider([r["host"] for r in mx_records]),
            "mx": mx_records,
            "spf": {
                "present": bool(spf_records),
                "record_count": len(spf_records),
                "record": spf_record,
                "all_mechanism": spf_all,
            },
            "dmarc": {
                "present": bool(dmarc_records),
                "record_count": len(dmarc_records),
                "record": dmarc_record,
                "policy": policy,
                "subdomain_policy": dmarc_tags.get("sp", "").lower() or None,
                "pct": pct if dmarc_records else None,
                "rua": dmarc_tags.get("rua"),
            },
            "spoofing_risk": risk,
            "issues": issues,
        }
    )


@mcp.tool(annotations=READ_ONLY)
@_handle_http_errors
async def screen_ofac_sanctions(
    query: str = "",
    program: str = "",
    crypto_only: bool = False,
    limit: int = 10,
) -> str:
    """Screen names, aliases, programs, or crypto wallets against the US OFAC SDN list."""
    cap = _clamp(limit, 1, MAX_LIMIT)
    q = query.strip().lower()
    prog = program.strip().lower()
    if not (q or prog or crypto_only):
        return _json({"error": "Provide at least one of query, program, or crypto_only=True."})

    entries = await _cached("ofac_sdn", OFAC_TTL_SECONDS, _load_ofac_sdn)
    matches: list[tuple[int, dict[str, Any]]] = []
    for entry in entries:
        if crypto_only and not entry["crypto_addresses"]:
            continue
        if prog and not any(prog in p for p in entry["programs_lower"]):
            continue
        rank = 2
        if q:
            if q not in entry["searchable"]:
                continue
            if q in entry["crypto_lower"] or q == entry["name"].lower() or q == entry["entity_number"].lower():
                rank = 0
            elif q in entry["name"].lower() or any(q in a["address"].lower() for a in entry["crypto_addresses"]):
                rank = 1
        matches.append((rank, entry))

    matches.sort(key=lambda pair: (pair[0], pair[1]["name"]))
    results: list[dict[str, Any]] = []
    for _, entry in matches[:cap]:
        crypto = entry["crypto_addresses"]
        matched_crypto = [c for c in crypto if q and q in c["address"].lower()]
        ordered_crypto = matched_crypto + [c for c in crypto if c not in matched_crypto]
        alts = entry["alt_names"]
        matched_alts = [a for a in alts if q and q in a.lower()]
        ordered_alts = matched_alts + [a for a in alts if a not in matched_alts]
        item: dict[str, Any] = {
            "entity_number": entry["entity_number"],
            "name": entry["name"],
            "type": entry["type"],
            "programs": entry["programs"],
            "alt_names": ordered_alts[:15],
            "alt_name_count": len(alts),
            "addresses": entry["addresses"][:5],
            "crypto_addresses": ordered_crypto[:20],
            "crypto_address_count": len(crypto),
        }
        if matched_crypto:
            item["matched_crypto_addresses"] = matched_crypto
        if entry["remarks"]:
            item["remarks"] = entry["remarks"][:500]
        results.append(item)

    return _json(
        {
            "source": "US Treasury OFAC SDN (via ITA CSL)",
            "total_matches": len(matches),
            "returned": len(results),
            "results": results,
        }
    )


def main() -> None:
    mcp.run(transport="stdio")


if __name__ == "__main__":
    main()
