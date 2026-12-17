# secops-mcp-server

[![Indexed on TensorBlock MCP Index](https://mcp-index.tensorblock.co/v1/servers/github-bergvictor-secops-mcp-server-6cc34d4c/badge.svg)](https://www.tensorblock.co/mcp/servers/github-bergvictor-secops-mcp-server-6cc34d4c)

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

## Related

For hosted zero-install browser checkers or Apify Actors that add persistent `onlyNew` deduplication and scheduled Slack/n8n alerts over these feeds, see [vimplement-tools.pages.dev/secops-cyber-threat-api](https://vimplement-tools.pages.dev/secops-cyber-threat-api/).
