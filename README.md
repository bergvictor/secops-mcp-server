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

## Local `stdio` vs Hosted Scheduled Alerts & Bulk Pipelines

Use this free MIT server for interactive Claude/Cursor lookups (`<=50` records per call). When you need hourly/daily schedules, persistent `onlyNew` deduplication, automatic CISA KEV cross-enrichment on NVD CVEs, NVD 120-day window clamping, bulk CSV/JSON exports, or Slack/Teams/PagerDuty routing without managing retries:

| Option | Pricing | What You Get |
| --- | --- | --- |
| **Zero-Install Remote MCP & x402 (Base USDC)** | `$0` MCP preview · `$0.005–$0.01/call` Base USDC (`eip155:8453`, zero API key) | Streamable HTTP MCP at [vimplement-tools.pages.dev/api/mcp](https://vimplement-tools.pages.dev/api/mcp) · Pay-per-call bulk JSON: [`/api/x402/cve-kev`](https://vimplement-tools.pages.dev/api/x402/cve-kev) (`$0.005`), [`/api/x402/sec-8k`](https://vimplement-tools.pages.dev/api/x402/sec-8k) (`$0.01`), [`/api/x402/ofac`](https://vimplement-tools.pages.dev/api/x402/ofac) (`$0.005`) · [x402 Docs](https://vimplement-tools.pages.dev/x402/) · [`/.well-known/x402`](https://vimplement-tools.pages.dev/.well-known/x402) |
| **Hosted Apify PPE Actors** | `$3–$6 / 1,000` (`$5/mo` free Apify credit, `$0` idle) | [CISA KEV & NIST NVD CVE 2.0 Scraper (`$4/1k`)](https://apify.com/vimplement/cisa-kev-nvd-cve-vulnerabilities-api) · [SEC Form 8-K Item 1.05 Cyber Breaches (`$6/1k`)](https://apify.com/vimplement/sec-form-8k-material-events-api) · [B2B Email MX/SPF/DMARC Verifier (`$3/1k`)](https://apify.com/vimplement/b2b-email-mx-smtp-deliverability-verifier) |
| **Ready-to-Import n8n Workflows** | Free (MIT JSON) | [Workflows #19 (SEC 8-K), #20 (CISA KEV PagerDuty/Slack) & #22 (OFAC KYC)](https://vimplement-tools.pages.dev/n8n-templates/) |
| **Done-For-You 48h Async Setup** | `$299` flat (`$0` retainer) | [Wire CISA KEV + SEC 8-K + OFAC alerts into Slack, Teams, Jira, PagerDuty, or n8n in 48h](https://vimplement-tools.pages.dev/dfy-setup/?preset=secops) |

### Zero-Install Remote MCP & x402 Base USDC Pay-Per-Call

Skip local `uvx`/Python installs by connecting directly to the hosted Streamable HTTP MCP server (zero API key required):

```bash
claude mcp add --transport http vimplement-live https://vimplement-tools.pages.dev/api/mcp
```

Cursor / Claude Desktop `mcp.json`: `{"mcpServers": {"vimplement-live": {"url": "https://vimplement-tools.pages.dev/api/mcp"}}}`

For direct pay-per-call bulk JSON on Base Mainnet USDC (`eip155:8453`, zero accounts or API keys): [`/api/x402/cve-kev`](https://vimplement-tools.pages.dev/api/x402/cve-kev) (`$0.005`, up to 100 CVEs), [`/api/x402/sec-8k`](https://vimplement-tools.pages.dev/api/x402/sec-8k) (`$0.01`, up to 75 filings), and [`/api/x402/ofac`](https://vimplement-tools.pages.dev/api/x402/ofac) (`$0.005`, up to 100 hits) — see [x402 Docs](https://vimplement-tools.pages.dev/x402/) and [`/.well-known/x402`](https://vimplement-tools.pages.dev/.well-known/x402).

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
- Hosted Apify Actors (`onlyNew` dedup, schedules, CSV/JSON & n8n/Slack): [CISA KEV & NVD CVE 2.0 (`$4/1k`)](https://apify.com/vimplement/cisa-kev-nvd-cve-vulnerabilities-api) · [SEC Form 8-K Cyber Breaches (`$6/1k`)](https://apify.com/vimplement/sec-form-8k-material-events-api) · [B2B Email Verifier (`$3/1k`)](https://apify.com/vimplement/b2b-email-mx-smtp-deliverability-verifier) · [SecOps API Suite](https://vimplement-tools.pages.dev/secops-cyber-threat-api/)
- Guide — CISA KEV & NIST NVD CVE 2.0 ransomware alert pipeline (Python & n8n): [vimplement-tools.pages.dev/guides/cisa-kev-nvd-cve-ransomware-alert-pipeline-python-n8n](https://vimplement-tools.pages.dev/guides/cisa-kev-nvd-cve-ransomware-alert-pipeline-python-n8n/)
- Guide — CISA KEV & SEC 8-K Item 1.05 Slack alerts in n8n: [vimplement-tools.pages.dev/guides/sec-8k-cisa-kev-slack-alerts](https://vimplement-tools.pages.dev/guides/sec-8k-cisa-kev-slack-alerts/)
- Guide — SEC Form 8-K Item 1.05 cyber breach webhook (Python & n8n): [vimplement-tools.pages.dev/guides/sec-form-8k-item-1-05-cyber-alert-webhook](https://vimplement-tools.pages.dev/guides/sec-form-8k-item-1-05-cyber-alert-webhook/)
- Done-for-you 48h async pipeline setup ($299 flat): [vimplement-tools.pages.dev/dfy-setup/?preset=secops](https://vimplement-tools.pages.dev/dfy-setup/?preset=secops)
- Full 22-tool hosted MCP toolkit: [github.com/bergvictor/vimplement-mcp-toolkit](https://github.com/bergvictor/vimplement-mcp-toolkit)
