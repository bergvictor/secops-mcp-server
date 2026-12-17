# Security Policy

## Supported Versions

| Version | Supported |
| ------- | --------- |
| 0.1.x   | Yes       |

## Reporting a Vulnerability

This server only performs read-only HTTP GET requests to official public endpoints (CISA KEV, NVD, SEC EDGAR, Cloudflare DoH, and US ITA CSL) and accepts no authentication secrets by default (`NVD_API_KEY` and `SEC_USER_AGENT` are optional).

If you discover a security vulnerability, please email victor.berg@vimplement.com with reproduction details instead of opening a public issue. Reports are acknowledged within 48 hours.