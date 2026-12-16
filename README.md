# SiteSpec Audit Lite (Free CLI)

Zero-dependency Node.js 20+ CLI to audit any public website for **HTTP Security Headers**, **Technical SEO/Meta**, and **AI Search & `/llms.txt` Readiness** with built-in SSRF protection.

## Quickstart (No `npm install` needed)

```bash
node cli/local_auditor.mjs --url https://example.com --out audit.json
```

### What's Included in Free Lite
- `cli/local_auditor.mjs`: Single-URL security, SEO/OpenGraph/JSON-LD, and AI bot (`GPTBot`, `OAI-SearchBot`, `ClaudeBot`, `PerplexityBot`, `Google-Extended`) diagnostics.
- `presets/robots-ai-search.txt`: Starter `robots.txt` allowing AI search indexing while blocking bulk model training.

---

## Need White-Label PDF Client Reports, n8n/Make Automations & Batch Prospecting?

Upgrade to **[SiteSpec Agency Audit Automation Kit (Pro Edition)](https://sitespecstudio.gumroad.com/l/sitespec-agency-audit-kit)** on Gumroad (`$29`, or `$19` with early-bird code `EARLYAGENCY`):
- **White-Label Executive HTML/PDF Report Generator** (agency branding + P0/P1/P2 roadmap)
- **3 Importable n8n Workflows** (Webhook-to-report, CSV bulk prospect qualifier, Weekly client regression monitor)
- **Make.com Scenario Blueprint + GitHub Actions CI/CD Quality Gate**
- **Full Security Header & `llms.txt` Preset Library** (Next.js, Vercel, Cloudflare Workers, Nginx)
- **Agency Delivery SOP, Pricing Guide & Value-First Outreach Templates**

---

## Ecosystem: Need Hosted Edge API Speed?

Pair this local CLI with the **SiteSpec Audit REST API** running on Cloudflare Workers (`0%` local CPU overhead):
- **RapidAPI Hub (Free Tier Included):** https://rapidapi.com/Fernandoalf06/api/sitespec-audit
- **Live Edge API Docs:** https://sitespec-audit-api.cllgfernando04.workers.dev/
- **API Client Examples, CI Gate & n8n Repo:** https://github.com/Fernandoalf06/sitespec-audit-examples
