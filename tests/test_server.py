from __future__ import annotations

import asyncio
import json
from typing import Any

import httpx
import pytest

from secops_mcp import server


@pytest.fixture(autouse=True)
def clear_cache() -> None:
    server._cache.clear()


def _mock_response(
    url: str,
    *,
    json_data: Any = None,
    text: str | None = None,
    status_code: int = 200,
) -> httpx.Response:
    req = httpx.Request("GET", url)
    if json_data is not None:
        return httpx.Response(status_code, json=json_data, request=req)
    return httpx.Response(status_code, content=(text or "").encode("utf-8"), request=req)


def test_cisa_kev_filter_sort_and_cache(monkeypatch: pytest.MonkeyPatch) -> None:
    calls = 0
    payload = {
        "catalogVersion": "2026.12.16",
        "dateReleased": "2026-12-16T00:00:00Z",
        "vulnerabilities": [
            {
                "cveID": "CVE-2024-0001",
                "vendorProject": "Acme",
                "product": "Gateway",
                "vulnerabilityName": "Auth Bypass",
                "dateAdded": "2024-01-10",
                "dueDate": "2024-01-31",
                "knownRansomwareCampaignUse": "Unknown",
                "requiredAction": "Patch.",
                "shortDescription": "Old bug.",
                "cwes": ["CWE-287"],
            },
            {
                "cveID": "CVE-2025-9999",
                "vendorProject": "Acme",
                "product": "VPN",
                "vulnerabilityName": "RCE",
                "dateAdded": "2025-06-01",
                "dueDate": "2025-06-22",
                "knownRansomwareCampaignUse": "Known",
                "requiredAction": "Patch immediately.",
                "shortDescription": "Remote code execution.",
                "cwes": ["CWE-78"],
            },
        ],
    }

    async def fake_get(url: str, **kwargs: Any) -> httpx.Response:
        nonlocal calls
        calls += 1
        return _mock_response(url, json_data=payload)

    monkeypatch.setattr(server, "_http_get", fake_get)

    res1 = json.loads(asyncio.run(server.search_cisa_kev(vendor="acme")))
    assert res1["total_matches"] == 2
    assert res1["results"][0]["cve_id"] == "CVE-2025-9999"

    res2 = json.loads(asyncio.run(server.search_cisa_kev(ransomware_only=True, query="CWE-78")))
    assert res2["total_matches"] == 1
    assert res2["results"][0]["cve_id"] == "CVE-2025-9999"
    assert calls == 1


def test_nvd_cve_lookup_and_validation(monkeypatch: pytest.MonkeyPatch) -> None:
    err = json.loads(asyncio.run(server.search_nvd_cves()))
    assert "error" in err
    bad = json.loads(asyncio.run(server.search_nvd_cves(cve_id="NOT-A-CVE")))
    assert "error" in bad

    seen_headers: dict[str, str] = {}
    payload = {
        "totalResults": 1,
        "vulnerabilities": [
            {
                "cve": {
                    "id": "CVE-2024-3094",
                    "published": "2024-03-29T17:15:00.000",
                    "lastModified": "2024-11-21T09:15:00.000",
                    "vulnStatus": "Analyzed",
                    "descriptions": [{"lang": "en", "value": "Malicious code in XZ Utils."}],
                    "metrics": {
                        "cvssMetricV31": [
                            {
                                "type": "Primary",
                                "cvssData": {
                                    "version": "3.1",
                                    "baseScore": 10.0,
                                    "baseSeverity": "CRITICAL",
                                    "vectorString": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H",
                                },
                            }
                        ]
                    },
                    "weaknesses": [{"description": [{"lang": "en", "value": "CWE-506"}]}],
                    "references": [{"url": "https://example.com/advisory"}],
                }
            }
        ],
    }

    async def fake_get(url: str, **kwargs: Any) -> httpx.Response:
        seen_headers.update(kwargs.get("headers") or {})
        return _mock_response(url, json_data=payload)

    monkeypatch.setenv("NVD_API_KEY", "test-key")
    monkeypatch.setattr(server, "_http_get", fake_get)

    res = json.loads(asyncio.run(server.search_nvd_cves(cve_id="cve-2024-3094")))
    assert seen_headers["apiKey"] == "test-key"
    assert res["results"][0]["cvss"]["score"] == 10.0
    assert res["results"][0]["cwes"] == ["CWE-506"]


def test_sec_cyber_disclosures_filters_item_105_and_deduplicates(monkeypatch: pytest.MonkeyPatch) -> None:
    payload = {
        "hits": {
            "hits": [
                {
                    "_id": "0001-26-0001:doc1.htm",
                    "_source": {
                        "adsh": "0001-26-0001",
                        "ciks": ["0000123456"],
                        "display_names": ["Alpha Corp (ALPH)"],
                        "form": "8-K",
                        "items": ["1.05"],
                        "file_date": "2026-10-01",
                    },
                },
                {
                    "_id": "0001-26-0001:ex99.htm",
                    "_source": {
                        "adsh": "0001-26-0001",
                        "ciks": ["0000123456"],
                        "display_names": ["Alpha Corp (ALPH)"],
                        "form": "8-K",
                        "items": ["1.05"],
                        "file_date": "2026-10-01",
                    },
                },
                {
                    "_id": "0001-26-0002:doc2.htm",
                    "_source": {
                        "adsh": "0001-26-0002",
                        "ciks": ["0000999999"],
                        "display_names": ["Beta Inc (BETA)"],
                        "form": "8-K",
                        "items": ["8.01"],
                        "file_date": "2026-11-01",
                    },
                },
            ]
        }
    }

    async def fake_get(url: str, **kwargs: Any) -> httpx.Response:
        return _mock_response(url, json_data=payload)

    monkeypatch.setattr(server, "_http_get", fake_get)

    res = json.loads(asyncio.run(server.search_sec_cyber_disclosures(days_back=90)))
    assert res["total_matches"] == 1
    assert res["results"][0]["company"] == "Alpha Corp (ALPH)"
    assert res["results"][0]["url"] == "https://www.sec.gov/Archives/edgar/data/123456/0001260001/doc1.htm"


def test_domain_email_security_strict_and_weak(monkeypatch: pytest.MonkeyPatch) -> None:
    records = {
        ("example.com", "MX"): {"Status": 0, "Answer": [{"type": 15, "data": "10 aspmx.l.google.com."}]},
        ("example.com", "TXT"): {
            "Status": 0,
            "Answer": [{"type": 16, "data": '"v=spf1 " "include:_spf.google.com -all"'}],
        },
        ("_dmarc.example.com", "TXT"): {
            "Status": 0,
            "Answer": [{"type": 16, "data": '"v=DMARC1; p=reject; rua=mailto:d@example.com"'}],
        },
        ("weak.com", "MX"): {"Status": 0, "Answer": [{"type": 15, "data": "10 weak-com.mail.protection.outlook.com."}]},
        ("weak.com", "TXT"): {"Status": 0, "Answer": [{"type": 16, "data": '"v=spf1 +all"'}]},
        ("_dmarc.weak.com", "TXT"): {"Status": 0, "Answer": []},
    }

    async def fake_get(url: str, **kwargs: Any) -> httpx.Response:
        p = kwargs["params"]
        return _mock_response(url, json_data=records[(p["name"], p["type"])])

    monkeypatch.setattr(server, "_http_get", fake_get)

    strict = json.loads(asyncio.run(server.check_domain_email_security("https://EXAMPLE.COM/")))
    assert strict["mail_provider"] == "Google Workspace"
    assert strict["spf"]["all_mechanism"] == "-all"
    assert strict["dmarc"]["policy"] == "reject"
    assert strict["spoofing_risk"] == "low"
    assert strict["issues"] == []

    weak = json.loads(asyncio.run(server.check_domain_email_security("weak.com")))
    assert weak["mail_provider"] == "Microsoft 365"
    assert weak["spoofing_risk"] == "high"
    assert len(weak["issues"]) == 2


def test_ofac_screening_filters_sdn_and_matches_wallet(monkeypatch: pytest.MonkeyPatch) -> None:
    wallet = "0x098B716B8Aaf21512996dC57EB0615e2383E2f96"
    csv_body = (
        "source,entity_number,type,programs,name,addresses,remarks,alt_names,ids\n"
        f"\"{server.OFAC_SDN_SOURCE}\",27307,Entity,DPRK3,LAZARUS GROUP,\"Pyongyang, KP\",\"\",\"HIDDEN COBRA\","
        f"\"Digital Currency Address - ETH, {wallet}; Digital Currency Address - BTC, 1abc\"\n"
        "\"Entity List (EL) - Bureau of Industry and Security\",999,Entity,,OTHER CORP,\"\",\"\",\"\",\"\"\n"
    )
    calls = 0

    async def fake_get(url: str, **kwargs: Any) -> httpx.Response:
        nonlocal calls
        calls += 1
        return _mock_response(url, text=csv_body)

    monkeypatch.setattr(server, "_http_get", fake_get)

    res = json.loads(asyncio.run(server.screen_ofac_sanctions(query=wallet.lower(), crypto_only=True)))
    assert res["total_matches"] == 1
    hit = res["results"][0]
    assert hit["name"] == "LAZARUS GROUP"
    assert hit["matched_crypto_addresses"] == [{"currency": "ETH", "address": wallet}]

    # Non-SDN rows are excluded and cached CSV is reused.
    other = json.loads(asyncio.run(server.screen_ofac_sanctions(query="OTHER CORP")))
    assert other["total_matches"] == 0
    assert calls == 1


def test_mcp_registers_five_tools() -> None:
    tools = asyncio.run(server.mcp.list_tools())
    assert {t.name for t in tools} == {
        "search_cisa_kev",
        "search_nvd_cves",
        "search_sec_cyber_disclosures",
        "check_domain_email_security",
        "screen_ofac_sanctions",
    }


def test_errors_and_validation(monkeypatch: pytest.MonkeyPatch) -> None:
    assert "error" in json.loads(asyncio.run(server.check_domain_email_security("not a domain")))
    assert "error" in json.loads(asyncio.run(server.screen_ofac_sanctions()))
    assert "error" in json.loads(asyncio.run(server.search_nvd_cves(severity="BOGUS")))

    async def fake_404(url: str, **kwargs: Any) -> httpx.Response:
        resp = _mock_response(url, status_code=404)
        raise httpx.HTTPStatusError("not found", request=resp.request, response=resp)

    monkeypatch.setattr(server, "_http_get", fake_404)
    not_found = json.loads(asyncio.run(server.search_nvd_cves(cve_id="CVE-1999-0001")))
    assert not_found["total_results"] == 0

    sec_err = json.loads(asyncio.run(server.search_sec_cyber_disclosures()))
    assert "HTTP 404" in sec_err["error"]
