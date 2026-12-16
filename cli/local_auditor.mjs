#!/usr/bin/env node
/**
 * SiteSpec Local & Edge Auditor CLI (Zero External Dependencies — Node.js 20+)
 * Inspects any public HTTP/HTTPS URL for Security Headers, Technical SEO/Meta,
 * and AI Crawler / llms.txt Readiness with strict SSRF protection.
 */

import dns from "node:dns/promises";
import fs from "node:fs/promises";
import net from "node:net";
import path from "node:path";
import { pathToFileURL } from "node:url";

const MAX_BODY_BYTES = 512 * 1024;
const REQUEST_TIMEOUT_MS = 8000;
const MAX_REDIRECTS = 4;

const AI_BOTS = [
  { name: "GPTBot", vendor: "OpenAI", purpose: "Model Training" },
  { name: "OAI-SearchBot", vendor: "OpenAI", purpose: "AI Search Indexing" },
  { name: "ClaudeBot", vendor: "Anthropic", purpose: "Model & Assistant Retrieval" },
  { name: "PerplexityBot", vendor: "Perplexity", purpose: "AI Answer Engine" },
  { name: "Google-Extended", vendor: "Google", purpose: "Gemini Grounding / Training" },
  { name: "CCBot", vendor: "Common Crawl", purpose: "Open Web Corpus" },
  { name: "Meta-ExternalAgent", vendor: "Meta", purpose: "AI Training & Retrieval" },
];

const BLOCKED_HOST_SUFFIXES = [".local", ".internal", ".arpa", ".localhost", ".home.arpa"];

export function isBlockedIp(ip) {
  if (!ip || typeof ip !== "string") return true;
  const normalized = ip.trim().toLowerCase();
  const v4 = normalized.startsWith("::ffff:") ? normalized.slice(7) : normalized;
  const version = net.isIP(v4);
  if (version === 4) {
    const parts = v4.split(".").map((p) => Number.parseInt(p, 10));
    if (parts.length !== 4 || parts.some((n) => Number.isNaN(n) || n < 0 || n > 255)) {
      return true;
    }
    const [a, b] = parts;
    if (a === 0) return true; // 0.0.0.0/8
    if (a === 10) return true; // 10.0.0.0/8 private
    if (a === 127) return true; // 127.0.0.0/8 loopback
    if (a === 169 && b === 254) return true; // 169.254.0.0/16 link-local / cloud metadata
    if (a === 172 && b >= 16 && b <= 31) return true; // 172.16.0.0/12 private
    if (a === 192 && b === 168) return true; // 192.168.0.0/16 private
    if (a === 100 && b >= 64 && b <= 127) return true; // 100.64.0.0/10 CGNAT
    if (a === 192 && b === 0 && parts[2] === 0) return true; // 192.0.0.0/24
    if (a >= 224) return true; // multicast / reserved
    return false;
  }
  if (net.isIP(normalized) === 6) {
    if (normalized === "::" || normalized === "::1") return true;
    if (normalized.startsWith("fe80:")) return true; // link-local
    if (normalized.startsWith("fc") || normalized.startsWith("fd")) return true; // ULA fc00::/7
    if (normalized.startsWith("ff")) return true; // multicast
    return false;
  }
  return true;
}

export function validatePublicUrl(rawUrl) {
  if (!rawUrl || typeof rawUrl !== "string") {
    throw new Error("URL must be a non-empty string.");
  }
  let parsed;
  try {
    parsed = new URL(rawUrl.trim());
  } catch {
    throw new Error(`Invalid URL format: ${rawUrl}`);
  }
  if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
    throw new Error(`Blocked URL scheme '${parsed.protocol}'. Only http/https allowed.`);
  }
  if (parsed.username || parsed.password) {
    throw new Error("Blocked URL: embedded credentials are not allowed.");
  }
  const host = parsed.hostname.toLowerCase().replace(/^\[|\]$/g, "");
  if (!host || host === "localhost" || host === "ip6-localhost" || host === "metadata.google.internal") {
    throw new Error(`Blocked hostname '${host}'.`);
  }
  for (const suffix of BLOCKED_HOST_SUFFIXES) {
    if (host.endsWith(suffix)) {
      throw new Error(`Blocked internal hostname suffix '${suffix}'.`);
    }
  }
  if (net.isIP(host) !== 0 && isBlockedIp(host)) {
    throw new Error(`Blocked private/loopback/metadata IP '${host}'.`);
  }
  return parsed;
}

async function assertHostResolvesPublic(hostname, lookupFn = dns.lookup) {
  const cleanHost = hostname.toLowerCase().replace(/^\[|\]$/g, "");
  if (net.isIP(cleanHost) !== 0) {
    if (isBlockedIp(cleanHost)) {
      throw new Error(`Blocked private IP '${cleanHost}'.`);
    }
    return;
  }
  const records = await lookupFn(cleanHost, { all: true });
  if (!Array.isArray(records) || records.length === 0) {
    throw new Error(`DNS resolution failed for '${cleanHost}'.`);
  }
  for (const rec of records) {
    if (isBlockedIp(rec.address)) {
      throw new Error(`DNS resolved '${cleanHost}' to blocked IP '${rec.address}'.`);
    }
  }
}

export function scoreToGrade(score) {
  if (score >= 95) return "A+";
  if (score >= 90) return "A";
  if (score >= 80) return "B";
  if (score >= 70) return "C";
  if (score >= 55) return "D";
  return "F";
}

function normalizeHeaders(headersInput) {
  const out = {};
  if (!headersInput) return out;
  if (typeof headersInput.forEach === "function") {
    headersInput.forEach((val, key) => {
      out[String(key).toLowerCase()] = String(val);
    });
    return out;
  }
  for (const [k, v] of Object.entries(headersInput)) {
    if (v !== undefined && v !== null) {
      out[String(k).toLowerCase()] = String(v);
    }
  }
  return out;
}

export function analyzeSecurityHeaders(headersInput, finalUrl = "https://example.com") {
  const headers = normalizeHeaders(headersInput);
  const checks = [
    {
      header: "strict-transport-security",
      weight: 20,
      severity: "P0",
      present: Boolean(headers["strict-transport-security"]),
      recommendation: "Add Strict-Transport-Security: max-age=31536000; includeSubDomains; preload",
    },
    {
      header: "content-security-policy",
      weight: 25,
      severity: "P0",
      present: Boolean(headers["content-security-policy"]),
      recommendation: "Define a Content-Security-Policy header restricting script-src and frame-ancestors.",
    },
    {
      header: "x-content-type-options",
      weight: 15,
      severity: "P1",
      present: (headers["x-content-type-options"] || "").toLowerCase().includes("nosniff"),
      recommendation: "Set X-Content-Type-Options: nosniff",
    },
    {
      header: "x-frame-options",
      weight: 15,
      severity: "P1",
      present: Boolean(headers["x-frame-options"]) || (headers["content-security-policy"] || "").toLowerCase().includes("frame-ancestors"),
      recommendation: "Set X-Frame-Options: DENY (or CSP frame-ancestors 'none').",
    },
    {
      header: "referrer-policy",
      weight: 10,
      severity: "P2",
      present: Boolean(headers["referrer-policy"]),
      recommendation: "Set Referrer-Policy: strict-origin-when-cross-origin",
    },
    {
      header: "permissions-policy",
      weight: 15,
      severity: "P2",
      present: Boolean(headers["permissions-policy"]),
      recommendation: "Set Permissions-Policy to disable unused browser APIs (camera, microphone, geolocation).",
    },
  ];

  let score = 0;
  const findings = [];
  for (const c of checks) {
    if (c.present) {
      score += c.weight;
    } else {
      findings.push({
        pillar: "security",
        severity: c.severity,
        title: `Missing or weak ${c.header}`,
        recommendation: c.recommendation,
      });
    }
  }

  if (finalUrl.startsWith("http://")) {
    score = Math.max(0, score - 25);
    findings.unshift({
      pillar: "security",
      severity: "P0",
      title: "Site served over unencrypted HTTP",
      recommendation: "Enforce HTTPS redirects across all routes.",
    });
  }

  const serverLeak = headers["x-powered-by"] || headers["server"] || "";
  if (headers["x-powered-by"]) {
    score = Math.max(0, score - 5);
    findings.push({
      pillar: "security",
      severity: "P2",
      title: `Technology fingerprint exposed via x-powered-by (${headers["x-powered-by"]})`,
      recommendation: "Strip X-Powered-By header at edge or server config.",
    });
  }

  return {
    score,
    grade: scoreToGrade(score),
    https_enforced: finalUrl.startsWith("https://"),
    server_header: serverLeak || null,
    checks: checks.map(({ header, present, severity }) => ({ header, present, severity })),
    findings,
  };
}

function extractMetaContent(html, attrName, attrValue) {
  const escaped = attrValue.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
  const patterns = [
    new RegExp(`<meta[^>]*${attrName}=["']${escaped}["'][^>]*content=["']([^"']*)["'][^>]*>`, "i"),
    new RegExp(`<meta[^>]*content=["']([^"']*)["'][^>]*${attrName}=["']${escaped}["'][^>]*>`, "i"),
  ];
  for (const re of patterns) {
    const match = html.match(re);
    if (match && match[1]) return match[1].trim();
  }
  return "";
}

export function analyzeMetadata(html = "", finalUrl = "https://example.com") {
  const titleMatch = html.match(/<title[^>]*>([\s\S]*?)<\/title>/i);
  const title = titleMatch ? titleMatch[1].replace(/\s+/g, " ").trim() : "";
  const description = extractMetaContent(html, "name", "description");
  const canonicalMatch = html.match(/<link[^>]*rel=["']canonical["'][^>]*href=["']([^"']*)["'][^>]*>/i);
  const canonical = canonicalMatch ? canonicalMatch[1].trim() : "";
  const ogTitle = extractMetaContent(html, "property", "og:title");
  const ogDescription = extractMetaContent(html, "property", "og:description");
  const ogImage = extractMetaContent(html, "property", "og:image");
  const twitterCard = extractMetaContent(html, "name", "twitter:card");
  const h1Matches = html.match(/<h1\b[^>]*>[\s\S]*?<\/h1>/gi) || [];

  const jsonLdTypes = [];
  const jsonLdRegex = /<script[^>]*type=["']application\/ld\+json["'][^>]*>([\s\S]*?)<\/script>/gi;
  let m;
  while ((m = jsonLdRegex.exec(html)) !== null) {
    try {
      const parsed = JSON.parse(m[1]);
      const items = Array.isArray(parsed) ? parsed : [parsed];
      for (const item of items) {
        if (item && item["@type"]) {
          jsonLdTypes.push(String(item["@type"]));
        }
      }
    } catch {
      // ignore malformed JSON-LD blocks during extraction
    }
  }

  let score = 0;
  const findings = [];

  if (title.length >= 10 && title.length <= 70) {
    score += 20;
  } else if (title.length > 0) {
    score += 10;
    findings.push({
      pillar: "meta",
      severity: "P2",
      title: `Title length suboptimal (${title.length} chars)`,
      recommendation: "Target 30–60 characters for clear SERP rendering.",
    });
  } else {
    findings.push({
      pillar: "meta",
      severity: "P0",
      title: "Missing <title> tag",
      recommendation: "Add a unique descriptive <title> tag on every indexable page.",
    });
  }

  if (description.length >= 50 && description.length <= 165) {
    score += 20;
  } else if (description.length > 0) {
    score += 10;
    findings.push({
      pillar: "meta",
      severity: "P2",
      title: `Meta description length suboptimal (${description.length} chars)`,
      recommendation: "Keep meta description between 110 and 160 characters.",
    });
  } else {
    findings.push({
      pillar: "meta",
      severity: "P1",
      title: "Missing meta description",
      recommendation: "Add <meta name=\"description\" content=\"...\">.",
    });
  }

  if (canonical) {
    score += 15;
  } else {
    findings.push({
      pillar: "meta",
      severity: "P1",
      title: "Missing canonical link tag",
      recommendation: `Add <link rel="canonical" href="${finalUrl}" /> to avoid duplicate URL indexing.`,
    });
  }

  if (h1Matches.length === 1) {
    score += 15;
  } else if (h1Matches.length > 1) {
    score += 8;
    findings.push({
      pillar: "meta",
      severity: "P2",
      title: `Multiple H1 tags detected (${h1Matches.length})`,
      recommendation: "Use a single primary <h1> heading per page.",
    });
  } else {
    findings.push({
      pillar: "meta",
      severity: "P1",
      title: "Missing <h1> heading",
      recommendation: "Add one semantic <h1> summarizing the page topic.",
    });
  }

  if (ogTitle && ogDescription && ogImage) {
    score += 15;
  } else {
    findings.push({
      pillar: "meta",
      severity: "P2",
      title: "Incomplete OpenGraph social tags (og:title, og:description, og:image)",
      recommendation: "Populate all three core OpenGraph tags for clean social & Slack previews.",
    });
  }

  if (twitterCard) {
    score += 5;
  }

  if (jsonLdTypes.length > 0) {
    score += 10;
  } else {
    findings.push({
      pillar: "meta",
      severity: "P2",
      title: "No valid JSON-LD structured data detected",
      recommendation: "Add Schema.org Organization, WebSite, or SoftwareApplication JSON-LD.",
    });
  }

  return {
    score: Math.min(100, score),
    grade: scoreToGrade(Math.min(100, score)),
    title,
    description,
    canonical,
    h1_count: h1Matches.length,
    opengraph_complete: Boolean(ogTitle && ogDescription && ogImage),
    twitter_card: twitterCard || null,
    json_ld_types: jsonLdTypes,
    findings,
  };
}

function parseRobotsAgentRules(robotsTxt) {
  const sections = new Map();
  let currentAgents = [];
  for (const rawLine of (robotsTxt || "").split(/\r?\n/)) {
    const line = rawLine.split("#")[0].trim();
    if (!line) continue;
    const colonIdx = line.indexOf(":");
    if (colonIdx === -1) continue;
    const directive = line.slice(0, colonIdx).trim().toLowerCase();
    const value = line.slice(colonIdx + 1).trim();
    if (directive === "user-agent") {
      const agentKey = value.toLowerCase();
      if (!sections.has(agentKey)) sections.set(agentKey, { allow: [], disallow: [] });
      currentAgents = [agentKey];
    } else if ((directive === "disallow" || directive === "allow") && currentAgents.length > 0) {
      for (const ag of currentAgents) {
        sections.get(ag)[directive].push(value);
      }
    }
  }
  return sections;
}

function evaluateBotPolicy(sections, botName) {
  const specific = sections.get(botName.toLowerCase());
  const wildcard = sections.get("*");
  const target = specific || wildcard;
  if (!target) return "implicit_allow";
  const hasRootDisallow = target.disallow.some((p) => p === "/");
  const hasRootAllow = target.allow.some((p) => p === "/");
  if (hasRootDisallow && !hasRootAllow) return "blocked";
  if (specific && !hasRootDisallow) return "explicit_allow";
  return "allowed_via_wildcard";
}

export function analyzeAiReadiness(robotsTxt = "", llmsTxt = "") {
  const sections = parseRobotsAgentRules(robotsTxt);
  const botMatrix = AI_BOTS.map((bot) => ({
    bot: bot.name,
    vendor: bot.vendor,
    purpose: bot.purpose,
    status: evaluateBotPolicy(sections, bot.name),
  }));

  const searchBotsAllowed = botMatrix
    .filter((b) => b.bot === "OAI-SearchBot" || b.bot === "PerplexityBot")
    .every((b) => b.status !== "blocked");

  const hasLlmsTxt = Boolean(llmsTxt && llmsTxt.trim().length >= 40);
  const llmsHasHeadings = /^\s*#\s+.+/m.test(llmsTxt || "");
  const llmsHasLinks = /\[[^\]]+\]\(https?:\/\/[^)]+\)/m.test(llmsTxt || "");

  let score = 0;
  const findings = [];

  if (robotsTxt && robotsTxt.trim().length > 0) {
    score += 20;
  } else {
    findings.push({
      pillar: "ai_ready",
      severity: "P1",
      title: "Missing robots.txt file",
      recommendation: "Publish a /robots.txt defining explicit rules for search vs. training AI crawlers.",
    });
  }

  if (searchBotsAllowed) {
    score += 30;
  } else {
    findings.push({
      pillar: "ai_ready",
      severity: "P0",
      title: "AI search crawlers (OAI-SearchBot / PerplexityBot) are blocked",
      recommendation: "Allow OAI-SearchBot and PerplexityBot in robots.txt to preserve AI citation visibility.",
    });
  }

  if (hasLlmsTxt) {
    score += 30;
    if (llmsHasHeadings && llmsHasLinks) {
      score += 20;
    } else {
      score += 10;
      findings.push({
        pillar: "ai_ready",
        severity: "P2",
        title: "/llms.txt exists but lacks structured Markdown headings or canonical links",
        recommendation: "Format /llms.txt with an H1 summary and curated Markdown links per llmstxt.org.",
      });
    }
  } else {
    findings.push({
      pillar: "ai_ready",
      severity: "P1",
      title: "Missing or empty /llms.txt",
      recommendation: "Publish /llms.txt at site root to guide LLM agents toward authoritative docs & pricing.",
    });
  }

  return {
    score: Math.min(100, score),
    grade: scoreToGrade(Math.min(100, score)),
    robots_txt_present: Boolean(robotsTxt && robotsTxt.trim().length > 0),
    llms_txt_present: hasLlmsTxt,
    llms_txt_length: (llmsTxt || "").trim().length,
    bot_matrix: botMatrix,
    findings,
  };
}

export function computeCompositeAudit({ targetUrl, security, meta, aiReady }) {
  const overallScore = Math.round(security.score * 0.35 + meta.score * 0.35 + aiReady.score * 0.30);
  const allFindings = [...security.findings, ...meta.findings, ...aiReady.findings];
  const severityRank = { P0: 0, P1: 1, P2: 2 };
  allFindings.sort((a, b) => (severityRank[a.severity] ?? 9) - (severityRank[b.severity] ?? 9));

  return {
    schema_version: "1.0.0",
    audited_at: new Date().toISOString(),
    target_url: targetUrl,
    overall_score: overallScore,
    overall_grade: scoreToGrade(overallScore),
    pillars: {
      security,
      meta,
      ai_ready: aiReady,
    },
    prioritized_findings: allFindings,
    summary_counts: {
      p0: allFindings.filter((f) => f.severity === "P0").length,
      p1: allFindings.filter((f) => f.severity === "P1").length,
      p2: allFindings.filter((f) => f.severity === "P2").length,
    },
  };
}

async function safeFetchText(rawUrl, { fetchFn = fetch, lookupFn = dns.lookup, maxBytes = MAX_BODY_BYTES } = {}) {
  let currentUrl = validatePublicUrl(rawUrl).toString();
  for (let hop = 0; hop <= MAX_REDIRECTS; hop += 1) {
    const parsed = validatePublicUrl(currentUrl);
    await assertHostResolvesPublic(parsed.hostname, lookupFn);

    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), REQUEST_TIMEOUT_MS);
    try {
      const resp = await fetchFn(currentUrl, {
        method: "GET",
        redirect: "manual",
        signal: controller.signal,
        headers: { "user-agent": "SiteSpec-Agency-Auditor/1.0 (+https://sitespec.dev)" },
      });
      if (resp.status >= 300 && resp.status < 400) {
        const location = resp.headers?.get ? resp.headers.get("location") : resp.headers?.location;
        if (!location) break;
        currentUrl = new URL(location, currentUrl).toString();
        continue;
      }
      const rawText = await resp.text();
      const body = rawText.length > maxBytes ? rawText.slice(0, maxBytes) : rawText;
      return {
        ok: resp.ok,
        status: resp.status,
        finalUrl: currentUrl,
        headers: resp.headers,
        body,
      };
    } finally {
      clearTimeout(timer);
    }
  }
  throw new Error(`Exceeded maximum redirect depth (${MAX_REDIRECTS}).`);
}

export async function auditUrl(rawUrl, options = {}) {
  const parsed = validatePublicUrl(rawUrl);
  const { apiUrl, apiKey, fetchFn = fetch, lookupFn = dns.lookup } = options;

  // Optional edge acceleration via SiteSpec Audit API when apiUrl is provided
  if (apiUrl) {
    const endpoint = `${apiUrl.replace(/\/+$/, "")}/v1/audit/full?url=${encodeURIComponent(parsed.toString())}`;
    const headers = apiKey ? { "x-api-key": apiKey } : {};
    const resp = await fetchFn(endpoint, { headers });
    if (resp.ok) {
      return await resp.json();
    }
  }

  const origin = parsed.origin;
  const pageRes = await safeFetchText(parsed.toString(), { fetchFn, lookupFn });
  let robotsBody = "";
  let llmsBody = "";
  try {
    const robotsRes = await safeFetchText(`${origin}/robots.txt`, { fetchFn, lookupFn });
    if (robotsRes.ok) robotsBody = robotsRes.body;
  } catch {
    robotsBody = "";
  }
  try {
    const llmsRes = await safeFetchText(`${origin}/llms.txt`, { fetchFn, lookupFn });
    if (llmsRes.ok) llmsBody = llmsRes.body;
  } catch {
    llmsBody = "";
  }

  const security = analyzeSecurityHeaders(pageRes.headers, pageRes.finalUrl);
  const meta = analyzeMetadata(pageRes.body, pageRes.finalUrl);
  const aiReady = analyzeAiReadiness(robotsBody, llmsBody);
  return computeCompositeAudit({
    targetUrl: pageRes.finalUrl,
    security,
    meta,
    aiReady,
  });
}

function parseCliArgs(argv) {
  const args = {};
  for (let i = 0; i < argv.length; i += 1) {
    const tok = argv[i];
    if (tok.startsWith("--")) {
      const key = tok.slice(2);
      const next = argv[i + 1];
      if (!next || next.startsWith("--")) {
        args[key] = true;
      } else {
        args[key] = next;
        i += 1;
      }
    }
  }
  return args;
}

async function runCli() {
  const args = parseCliArgs(process.argv.slice(2));
  if (args.help || (!args.url && !args.batch)) {
    console.log("Usage: node local_auditor.mjs --url <https://example.com> [--out audit.json] [--api-url <url>] [--api-key <key>]");
    console.log("       node local_auditor.mjs --batch <urls.csv> --out-dir <./audits>");
    process.exit(args.help ? 0 : 1);
  }

  if (args.url) {
    const result = await auditUrl(args.url, { apiUrl: args["api-url"], apiKey: args["api-key"] });
    const serialized = JSON.stringify(result, null, 2);
    if (args.out) {
      await fs.mkdir(path.dirname(path.resolve(args.out)), { recursive: true });
      await fs.writeFile(args.out, serialized + "\n", "utf-8");
      console.log(`Audit written to ${args.out} (Score: ${result.overall_score}/100, Grade: ${result.overall_grade})`);
    } else {
      console.log(serialized);
    }
    return;
  }

  if (args.batch) {
    const outDir = path.resolve(args["out-dir"] || "./audits");
    await fs.mkdir(outDir, { recursive: true });
    const csvText = await fs.readFile(args.batch, "utf-8");
    const urls = csvText
      .split(/\r?\n/)
      .map((line) => line.split(",")[0].trim())
      .filter((line) => line && !line.toLowerCase().startsWith("url"));
    const summary = [];
    for (const target of urls) {
      try {
        const result = await auditUrl(target, { apiUrl: args["api-url"], apiKey: args["api-key"] });
        const slug = new URL(result.target_url).hostname.replace(/[^a-z0-9.-]/gi, "_");
        const outFile = path.join(outDir, `${slug}.json`);
        await fs.writeFile(outFile, JSON.stringify(result, null, 2) + "\n", "utf-8");
        summary.push({ url: target, score: result.overall_score, grade: result.overall_grade, file: outFile });
      } catch (err) {
        summary.push({ url: target, error: err.message });
      }
    }
    await fs.writeFile(path.join(outDir, "batch_summary.json"), JSON.stringify(summary, null, 2) + "\n", "utf-8");
    console.log(`Batch completed: ${summary.length} targets processed into ${outDir}`);
  }
}

const isMain = process.argv[1] && pathToFileURL(path.resolve(process.argv[1])).href === import.meta.url;
if (isMain) {
  runCli().catch((err) => {
    console.error(`Error: ${err.message}`);
    process.exit(1);
  });
}
