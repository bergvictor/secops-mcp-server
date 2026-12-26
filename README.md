# secops-mcp-server

[![secops-mcp MCP server](https://glama.ai/mcp/servers/bergvictor/secops-mcp-server/badges/score.svg)](https://glama.ai/mcp/servers/bergvictor/secops-mcp-server)

Standalone, MIT-licensed Model Context Protocol (MCP) server for querying five public cybersecurity and compliance data sources directly over `stdio`. No API keys are required for default operation.

## Instant Hosted Cloud Access (Zero Local Setup)

Skip local `uvx`/Python setup — query CISA KEV, SEC Form 8-K & OFAC sanctions directly over hosted MCP, pay per call in Base USDC with no API key, or run scheduled bulk SecOps alerts with Card/PayPal:

| Access Mode | Pricing & Billing | Direct Live Endpoints |
| --- | --- | --- |
| **Free Preview Remote MCP** | **`$0`** (zero auth, zero install) | [`vimplement-tools.pages.dev/api/mcp`](https://vimplement-tools.pages.dev/api/mcp) — `15` zero-auth tools + `x402_bulk_data_query` |
| **Pure Pay-Per-Call x402 MCP / REST** | **`$0.005–$0.01 / call`** (Base USDC, no API key) | [`vimplement-tools.pages.dev/api/x402/mcp`](https://vimplement-tools.pages.dev/api/x402/mcp) · [`vimplement-tools.pages.dev/x402/`](https://vimplement-tools.pages.dev/x402/) (25 PaidByBots-verified Base USDC endpoints incl. [`/api/x402/cve-kev`](https://vimplement-tools.pages.dev/api/x402/cve-kev), [`/api/x402/sec-8k`](https://vimplement-tools.pages.dev/api/x402/sec-8k), [`/api/x402/ofac`](https://vimplement-tools.pages.dev/api/x402/ofac)) |
| **Managed Bulk API on Apify Store** | **`$1.50–$3 / 1k`** (`$1–$4/1k` suite, Card/PayPal live) | [CISA KEV & NVD CVE 2.0](https://apify.com/vimplement/cisa-kev-nvd-cve-vulnerabilities-api) · [SEC Form 8-K Cyber Breaches](https://apify.com/vimplement/sec-form-8k-material-events-api) · [B2B Email MX/SPF/DMARC Verifier](https://apify.com/vimplement/b2b-email-mx-smtp-deliverability-verifier) |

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
| **Zero-Auth Instant Remote MCP & x402 (Base USDC)** | `$0` MCP preview · `$0.005–$0.01/call` Base USDC (`eip155:8453`, zero API key) | **15 live hosted tools** (Healthy on Glama & Official MCP Registry `v1.24.0`) at [vimplement-tools.pages.dev/api/mcp](https://vimplement-tools.pages.dev/api/mcp) ([Quickstart](https://vimplement-tools.pages.dev/mcp-server/)) · **15 x402 endpoints** (OpenAPI 3.0.3): [`/api/x402/cve-kev`](https://vimplement-tools.pages.dev/api/x402/cve-kev) (`$0.005`), [`/api/x402/sec-8k`](https://vimplement-tools.pages.dev/api/x402/sec-8k) (`$0.01`), [`/api/x402/ofac`](https://vimplement-tools.pages.dev/api/x402/ofac) (`$0.005`) · [x402 Docs](https://vimplement-tools.pages.dev/x402/) · [OpenAPI 3.0.3](https://vimplement-tools.pages.dev/api/x402/openapi.json) · [`/.well-known/x402`](https://vimplement-tools.pages.dev/.well-known/x402) |
| **Hosted Apify PPE Actors** | `$1.50–$3 / 1,000` (Gold `-40%` · `$0.00005` start · `$5/mo` free credit, `$0` idle) | [CISA KEV & NIST NVD CVE 2.0 Scraper (`$2/1k`, Gold `$1.20`)](https://apify.com/vimplement/cisa-kev-nvd-cve-vulnerabilities-api) · [SEC Form 8-K Item 1.05 Cyber Breaches (`$3/1k`, Gold `$1.80`)](https://apify.com/vimplement/sec-form-8k-material-events-api) · [B2B Email MX/SPF/DMARC Verifier (`$1.50/1k`, Gold `$0.90`)](https://apify.com/vimplement/b2b-email-mx-smtp-deliverability-verifier) |
| **Ready-to-Import n8n Workflows** | Free (MIT JSON) | [Workflows #19 (SEC 8-K), #20 (CISA KEV PagerDuty/Slack) & #22 (OFAC KYC)](https://vimplement-tools.pages.dev/n8n-templates/) |
| **Done-For-You 48-Hour Automation Packages** | `$499–$1,499` fixed (`$299` single-pipeline starter, `$0` retainer) | [Done-For-You 48-Hour n8n / Slack / CRM Automation Packages](https://vimplement-tools.pages.dev/automation-packages/) · [SecOps quick setup (`$299`) for CISA KEV + SEC 8-K + OFAC alerts into Slack, Teams, Jira, PagerDuty, or n8n](https://vimplement-tools.pages.dev/dfy-setup/?preset=secops) |

### Zero-Auth Instant Remote MCP (`15` Live Tools) & x402 Base USDC Pay-Per-Call

Skip local `uvx`/Python installs by connecting directly to our hosted **15-tool Streamable HTTP Remote MCP** (Healthy on Glama & Official MCP Registry `v1.24.0`, zero API key required — see [MCP Server Quickstart](https://vimplement-tools.pages.dev/mcp-server/)):

```bash
claude mcp add --transport http vimplement-live https://vimplement-tools.pages.dev/api/mcp
```

Cursor / Claude Desktop `mcp.json`: `{"mcpServers": {"vimplement-live": {"url": "https://vimplement-tools.pages.dev/api/mcp"}}}`

For direct pay-per-call bulk JSON on Base Mainnet USDC (`eip155:8453`, **15 endpoints**, `$0.005–$0.01/call`, zero accounts or API keys): [`/api/x402/cve-kev`](https://vimplement-tools.pages.dev/api/x402/cve-kev) (`$0.005`, up to 100 CVEs), [`/api/x402/sec-8k`](https://vimplement-tools.pages.dev/api/x402/sec-8k) (`$0.01`, up to 75 filings), and [`/api/x402/ofac`](https://vimplement-tools.pages.dev/api/x402/ofac) (`$0.005`, up to 100 hits) — see [x402 Docs](https://vimplement-tools.pages.dev/x402/), [OpenAPI 3.0.3 Spec](https://vimplement-tools.pages.dev/api/x402/openapi.json), and [`/.well-known/x402`](https://vimplement-tools.pages.dev/.well-known/x402).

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
- Hosted Apify Actors (`onlyNew` dedup, schedules, CSV/JSON & n8n/Slack; up to 40% off on Apify Gold): [CISA KEV & NVD CVE 2.0 (`$2/1k`, Gold `$1.20`)](https://apify.com/vimplement/cisa-kev-nvd-cve-vulnerabilities-api) · [SEC Form 8-K Cyber Breaches (`$3/1k`, Gold `$1.80`)](https://apify.com/vimplement/sec-form-8k-material-events-api) · [B2B Email Verifier (`$1.50/1k`, Gold `$0.90`)](https://apify.com/vimplement/b2b-email-mx-smtp-deliverability-verifier) · [SecOps API Suite](https://vimplement-tools.pages.dev/secops-cyber-threat-api/)
- Guide — CISA KEV & NIST NVD CVE 2.0 ransomware alert pipeline (Python & n8n): [vimplement-tools.pages.dev/guides/cisa-kev-nvd-cve-ransomware-alert-pipeline-python-n8n](https://vimplement-tools.pages.dev/guides/cisa-kev-nvd-cve-ransomware-alert-pipeline-python-n8n/)
- Guide — CISA KEV & SEC 8-K Item 1.05 Slack alerts in n8n: [vimplement-tools.pages.dev/guides/sec-8k-cisa-kev-slack-alerts](https://vimplement-tools.pages.dev/guides/sec-8k-cisa-kev-slack-alerts/)
- Guide — SEC Form 8-K Item 1.05 cyber breach webhook (Python & n8n): [vimplement-tools.pages.dev/guides/sec-form-8k-item-1-05-cyber-alert-webhook](https://vimplement-tools.pages.dev/guides/sec-form-8k-item-1-05-cyber-alert-webhook/)
- Done-For-You 48-Hour n8n / Slack / CRM Automation Packages (`$499–$1,499`): [vimplement-tools.pages.dev/automation-packages](https://vimplement-tools.pages.dev/automation-packages/) · [SecOps single-pipeline setup (`$299`)](https://vimplement-tools.pages.dev/dfy-setup/?preset=secops)
- Zero-Auth 15-tool Remote MCP Quickstart & 22-tool hosted MCP toolkit (`v1.24.0` on Official MCP Registry & Glama): [vimplement-tools.pages.dev/mcp-server](https://vimplement-tools.pages.dev/mcp-server/) · [github.com/bergvictor/vimplement-mcp-toolkit](https://github.com/bergvictor/vimplement-mcp-toolkit)

## Glama Listing & Online Inspector

View the [secops-mcp listing on Glama](https://glama.ai/mcp/servers/bergvictor/secops-mcp-server) to:

- browse the 5 read-only tool definitions and inspect the Grade A quality score
- test the server online using [MCP Inspector](https://glama.ai/mcp/inspector)
