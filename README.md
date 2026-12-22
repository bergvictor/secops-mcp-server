# secops-mcp-server

Standalone, MIT-licensed Model Context Protocol (MCP) server for querying five public cybersecurity and compliance data sources directly over `stdio`. No API keys are required for default operation.

## Tools

| Tool | Parameters | Official Source | Cache |
| --- | --- | --- | --- |
| `search_cisa_kev` | `query`, `vendor`, `product`, `ransomware_only`, `limit` | CISA Known Exploited Vulnerabilities JSON | 15 min |
| `search_nvd_cves` | `cve_id`, `keyword`, `severity`, `limit` | NIST NVD CVE 2.0 API | None |
| `search_sec_cyber_disclosures` | `query`, `days_back` (default `90`), `limit` | SEC EDGAR EFTS (`8-K`, filtered to `Item 1.05`) | None |
| `check_domain_email_security` | `domain` | Cloudflare DNS-over-HTTPS (`MX`, `TXT` SPF, `_dmarc` TXT) | None |
| `screen_ofac_sanctions` | `query`, `program`, `crypto_only`, `limit` | US ITA Consolidated Screening List CSV (OFAC SDN subset) | 30 min |

All tools are read-only, return compact JSON, and clamp `limit` to `1..50` (default `10`).

- `check_domain_email_security` parses `MX` priorities and common mail providers (Google Workspace, Microsoft 365, Proofpoint, Mimecast, Proton Mail, Fastmail, Zoho Mail, Amazon SES/WorkMail, Cloudflare Email Routing, Barracuda, Cisco Secure Email, Broadcom), SPF `all` qualifiers, DMARC policy/`pct`/`rua`, and returns a `low`/`medium`/`high` spoofing-risk summary.
- `screen_ofac_sanctions` filters strictly to `Specially Designated Nationals (SDN) - Treasury Department` and supports matching names, aliases, entity numbers, sanction programs, and exact or partial cryptocurrency wallet addresses.

## Installation

Run directly with `uvx`:

```bash
uvx --from git+https://github.com/bergvictor/secops-mcp-server secops-mcp
```

Or install locally inside a virtual environment (Python 3.10+):

```bash
git clone https://github.com/bergvictor/secops-mcp-server.git
cd secops-mcp-server
python -m venv .venv
.venv/bin/pip install .
```

Or build and run with Docker:

```bash
docker build -t secops-mcp-server .
docker run -i --rm secops-mcp-server
```

## Client Configuration

### Claude Desktop

Add to `claude_desktop_config.json`:

```json
{
  "mcpServers": {
    "secops-mcp": {
      "command": "uvx",
      "args": ["--from", "git+https://github.com/bergvictor/secops-mcp-server", "secops-mcp"]
    }
  }
}
```

### Cursor

Add the same `mcpServers` entry to `.cursor/mcp.json` (project) or `~/.cursor/mcp.json` (global):

```json
{
  "mcpServers": {
    "secops-mcp": {
      "command": "uvx",
      "args": ["--from", "git+https://github.com/bergvictor/secops-mcp-server", "secops-mcp"]
    }
  }
}
```

### Claude Code

```bash
claude mcp add secops-mcp -- uvx --from git+https://github.com/bergvictor/secops-mcp-server secops-mcp
```

## Optional Environment Variables

| Variable | Purpose |
| --- | --- |
| `NVD_API_KEY` | Optional NIST NVD API key for higher rate limits on `search_nvd_cves`. |
| `SEC_USER_AGENT` | Optional contact `User-Agent` header sent to SEC EDGAR (recommended format: `AppName contact@domain.com`). |

## Example Prompts

- `Check CISA KEV for ransomware-linked vulnerabilities added for Ivanti.`
- `Look up CVE-2024-3094 in NIST NVD and summarize the CVSS score and CWE.`
- `List SEC 8-K Item 1.05 cybersecurity disclosures filed in the last 90 days.`
- `Check SPF, DMARC, and MX records for stripe.com.`
- `Screen 0x098B716B8Aaf21512996dC57EB0615e2383E2f96 against the OFAC SDN list.`

## Development

```bash
python -m venv .venv
.venv/bin/pip install -e ".[dev]"
.venv/bin/pytest
```

## License

[MIT](LICENSE)

## Related Tools & Guides

- Live browser checker (CISA KEV & NIST NVD CVE): [vimplement-tools.pages.dev/cve-kev-lookup](https://vimplement-tools.pages.dev/cve-kev-lookup/)
- Hosted SecOps & cyber threat APIs (Apify Actors with `onlyNew` deduplication and scheduled Slack/n8n alerts): [vimplement-tools.pages.dev/secops-cyber-threat-api](https://vimplement-tools.pages.dev/secops-cyber-threat-api/)
- Guide — CISA KEV & NIST NVD CVE 2.0 ransomware alert pipeline (Python & n8n): [vimplement-tools.pages.dev/guides/cisa-kev-nvd-cve-ransomware-alert-pipeline-python-n8n](https://vimplement-tools.pages.dev/guides/cisa-kev-nvd-cve-ransomware-alert-pipeline-python-n8n/)
- Guide — CISA KEV & SEC 8-K Item 1.05 Slack alerts in n8n: [vimplement-tools.pages.dev/guides/sec-8k-cisa-kev-slack-alerts](https://vimplement-tools.pages.dev/guides/sec-8k-cisa-kev-slack-alerts/)
- Guide — SEC Form 8-K Item 1.05 cyber breach webhook (Python & n8n): [vimplement-tools.pages.dev/guides/sec-form-8k-item-1-05-cyber-alert-webhook](https://vimplement-tools.pages.dev/guides/sec-form-8k-item-1-05-cyber-alert-webhook/)
- Done-for-you 48h async pipeline setup ($299 flat): [vimplement-tools.pages.dev/dfy-setup/?preset=secops](https://vimplement-tools.pages.dev/dfy-setup/?preset=secops)
