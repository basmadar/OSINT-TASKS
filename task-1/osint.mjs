import { Resolver } from "node:dns/promises";
import { mkdir, mkdtemp, rename, rm, rmdir } from "node:fs/promises";
import { createRequire } from "node:module";
import { BlockList, isIP } from "node:net";
import { dirname, extname, resolve } from "node:path";
import { pathToFileURL } from "node:url";
import { parseArgs } from "node:util";

const demoHost = "example.com";
const demoIP = "192.0.2.10";
const dayMs = 86400000;

class LookupError extends Error {
  constructor(status, message) {
    super(message);
    this.status = status;
  }
}

function websiteHost(input) {
  if (!input || /\s/.test(input.trim())) throw new Error("Enter a public website URL or domain.");
  const value = input.trim();
  const url = new URL(value.includes("://") ? value : `https://${value}`);
  const host = url.hostname.replace(/\.$/, "");
  const validLabel = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/;
  if (!["http:", "https:"].includes(url.protocol) || url.username || url.password ||
      host.length > 253 || !host.includes(".") || isIP(host) ||
      !host.split(".").every(label => validLabel.test(label))) {
    throw new Error("Enter a public HTTP(S) website by its domain name.");
  }
  return host;
}

const nonPublic = new BlockList();
for (const [prefix, bits] of [
  ["0.0.0.0", 8], ["10.0.0.0", 8], ["100.64.0.0", 10], ["127.0.0.0", 8],
  ["169.254.0.0", 16], ["172.16.0.0", 12], ["192.0.0.0", 24], ["192.0.2.0", 24],
  ["192.168.0.0", 16], ["198.18.0.0", 15], ["198.51.100.0", 24], ["203.0.113.0", 24],
  ["224.0.0.0", 3],
]) {
  nonPublic.addSubnet(prefix, bits);
}
nonPublic.addSubnet("2001:db8::", 32, "ipv6");
nonPublic.addSubnet("3fff::", 20, "ipv6");
const globalIPv6 = new BlockList();
globalIPv6.addSubnet("2000::", 3, "ipv6");

async function sampleAddress(host) {
  const resolver = new Resolver({ timeout: 3000, tries: 2 });
  const queries = await Promise.allSettled([resolver.resolve4(host), resolver.resolve6(host)]);
  const ipv4 = queries[0].value?.sort().find(ip => !nonPublic.check(ip));
  const ipv6 = queries[1].value?.sort().find(ip =>
    globalIPv6.check(ip, "ipv6") && !nonPublic.check(ip, "ipv6"));
  return ipv4 ?? ipv6 ?? null;
}

function requestUrl(base, params) {
  const url = new URL(base);
  url.search = new URLSearchParams(params);
  return url;
}

async function fetchJson(url, headers) {
  try {
    const response = await fetch(url, {
      headers: { Accept: "application/json", ...headers },
      redirect: "manual",
      signal: AbortSignal.timeout(20000),
    });
    if (response.status === 404) throw new LookupError("No record", "HTTP 404");
    if ([401, 402, 403].includes(response.status)) {
      throw new LookupError("Access denied", `HTTP ${response.status}. Check the key and plan.`);
    }
    if (response.status === 429) throw new LookupError("Rate limited", "HTTP 429");
    if (!response.ok) throw new LookupError("API error", `HTTP ${response.status}`);
    return await response.json();
  } catch (error) {
    if (error instanceof LookupError) throw error;
    if (error.name === "TimeoutError") throw new LookupError("Timed out", "Request exceeded 20 seconds.");
    if (error instanceof SyntaxError) throw new LookupError("API error", "The response was not valid JSON.");
    throw new LookupError("Network error", "Could not complete the HTTPS request.");
  }
}

function metrics(entries) {
  return entries.filter(([, value]) =>
    (typeof value === "string" && value.trim()) || Number.isFinite(value));
}

function dateValue(value) {
  const milliseconds = typeof value === "number" ? value * 1000 : Date.parse(value);
  return Number.isFinite(milliseconds) && milliseconds > 0 && milliseconds < 253402300800000
    ? milliseconds / dayMs + 25569 : null;
}

const providers = [
  {
    name: "VirusTotal", key: "VIRUSTOTAL_API_KEY", scope: "Domain reputation",
    query: context => context.host,
    guide: "Security-vendor verdicts from the latest domain report.",
    docs: "https://docs.virustotal.com/reference/domain-info",
    request: (host, key) => fetchJson(`https://www.virustotal.com/api/v3/domains/${host}`, { "x-apikey": key }),
    parse(body) {
      const attributes = body?.data?.attributes;
      const stats = attributes?.last_analysis_stats;
      return {
        values: metrics([
          ["Malicious", stats?.malicious], ["Suspicious", stats?.suspicious],
          ["Harmless", stats?.harmless], ["Undetected", stats?.undetected],
        ]),
        date: dateValue(attributes?.last_analysis_date),
      };
    },
    fixture: { data: { attributes: { last_analysis_stats: {
      malicious: 0, suspicious: 1, harmless: 61, undetected: 28,
    }, last_analysis_date: 1794700800 } } },
  },
  {
    name: "SecurityTrails", key: "SECURITYTRAILS_API_KEY", scope: "Domain registration",
    query: context => context.registration,
    guide: "Registrar and registration dates from the provider’s WHOIS record.",
    docs: "https://docs.securitytrails.com/reference/get-whois-old-1",
    request: (host, key) => fetchJson(`https://api.securitytrails.com/v1/domain/${host}/whois`, { APIKEY: key }),
    parse(body) {
      const fields = body?.result ?? body;
      return {
        values: metrics([
          ["Registrar", fields?.registrarName], ["Expires (UTC)", fields?.expiresDate?.slice?.(0, 10)],
        ]),
        date: dateValue(fields?.createdDate),
      };
    },
    fixture: { registrarName: "Example Registrar", createdDate: "2010-06-10", expiresDate: "2030-06-10" },
  },
  {
    name: "AbuseIPDB", key: "ABUSEIPDB_API_KEY", scope: "IP reputation",
    query: context => context.ip,
    guide: "Community reports for the sampled IP over 90 days. Shared IPs may serve other sites.",
    docs: "https://docs.abuseipdb.com/#check-endpoint",
    request: (ip, key) => fetchJson(requestUrl("https://api.abuseipdb.com/api/v2/check",
      { ipAddress: ip, maxAgeInDays: "90" }), { Key: key }),
    parse(body) {
      const item = body?.data;
      return {
        values: metrics([
          ["Abuse confidence (0–100)", item?.abuseConfidenceScore],
          ["Reports (90 days)", item?.totalReports],
          ["Reporters (90 days)", item?.numDistinctUsers],
        ]),
        date: dateValue(item?.lastReportedAt),
      };
    },
    fixture: { data: { abuseConfidenceScore: 5, totalReports: 2, numDistinctUsers: 2,
      lastReportedAt: "2026-11-08T08:12:00Z" } },
  },
  {
    name: "IPinfo Lite", key: "IPINFO_TOKEN", scope: "IP network and country",
    query: context => context.ip,
    guide: "Network and country for the sampled IP. The country is an IP geolocation estimate.",
    docs: "https://ipinfo.io/developers/lite-api",
    request: (ip, key) => fetchJson(`https://api.ipinfo.io/lite/${encodeURIComponent(ip)}`,
      { Authorization: `Bearer ${key}` }),
    parse: body => ({
      values: metrics([["ASN", body?.asn], ["Network", body?.as_name], ["Country", body?.country]]),
      date: null,
    }),
    fixture: { asn: "AS64496", as_name: "Example Network", country: "United States" },
  },
  {
    name: "BuiltWith", key: "BUILTWITH_API_KEY", scope: "Technology group counts",
    query: context => context.host,
    guide: "Root-domain index coverage. Group counts reflect BuiltWith’s most recent index.",
    docs: "https://api.builtwith.com/free-api",
    request: (host, key) => fetchJson(requestUrl("https://api.builtwith.com/free1/api.json",
      { KEY: key, LOOKUP: host })),
    parse(body) {
      if (body?.Errors?.length || body?.errors?.length) {
        throw new LookupError("API error", "BuiltWith returned an error. Check the key, quota and domain.");
      }
      const groups = Array.isArray(body?.groups) ? body.groups : [];
      const active = groups.filter(group => Number.isFinite(group?.live) && group.live > 0);
      return {
        values: groups.length ? metrics([
          ["Indexed domain", body?.domain], ["Groups with live detections", active.length],
          ["Groups indexed", groups.length],
        ]) : [],
        date: dateValue(body?.last),
      };
    },
    fixture: { domain: demoHost, groups: [{ name: "analytics", live: 2 }, { name: "javascript", live: 1 },
      { name: "hosting", live: 1 }, { name: "widgets", live: 0 }], last: 1794614400 },
  },
];

async function lookup(provider, context) {
  const query = provider.query(context);
  const row = { ...provider, query, values: [], date: null };
  const key = process.env[provider.key]?.trim();
  if (!context.demo && !key) return { ...row, status: "Missing key", detail: `Set ${provider.key}.` };
  if (!query) return { ...row, status: "No public IP", detail: "DNS returned no usable public address." };
  try {
    const body = context.demo ? provider.fixture : await provider.request(query, key);
    const parsed = provider.parse(body);
    if (!parsed.values.length && parsed.date === null) {
      return { ...row, status: "No data", detail: "The response contained no supported fields." };
    }
    return { ...row, ...parsed, status: context.demo ? "Sample" : "Retrieved" };
  } catch (error) {
    if (error instanceof LookupError) return { ...row, status: error.status, detail: error.message };
    return { ...row, status: "API error", detail: "Could not interpret the provider response." };
  }
}

function spreadsheetText(value) {
  const text = String(value).replace(/[\x00-\x1f\x7f]/g, " ").trim().slice(0, 150);
  return /^[=+\-@]/.test(text) ? `'${text}` : text;
}

async function spreadsheetLibrary() {
  if (!process.env.ARTIFACT_MODULES) return import("@oai/artifact-tool");
  const require = createRequire(resolve(process.env.ARTIFACT_MODULES, "..", "osint-resolver.cjs"));
  return import(pathToFileURL(require.resolve("@oai/artifact-tool")).href);
}

async function exportReport(context, rows, output) {
  const { Workbook, SpreadsheetFile } = await spreadsheetLibrary();
  const workbook = Workbook.create();
  const sheet = workbook.worksheets.add("Comparison");
  sheet.showGridLines = false;
  sheet.tabColor = "#264361";

  sheet.getRange("A2").values = [["Website OSINT comparison"]];
  sheet.getRange("A3").values = [[context.demo ? "SAMPLE ONLY · Synthetic API responses" : "LIVE · Provider API responses"]];
  sheet.getRange("A4").values = [[`Website ${context.host}`]];
  sheet.getRange("C4").values = [[`Sampled IP ${context.ip ?? "unavailable"}`]];
  sheet.getRange("E4").values = [[`Generated ${context.timestamp} UTC`]];

  sheet.getRange("A6:G11").values = [
    ["Provider", "Evidence", "Query sent", "Status", "Findings", "Evidence date (UTC)", "How to read the result"],
    ...rows.map(row => [
      row.name, row.scope, row.query ?? "Unavailable", row.status,
      row.detail ?? row.values.map(([label, value]) => `${label}: ${spreadsheetText(value)}`).join("\n"),
      row.date, row.guide,
    ]),
  ];
  sheet.getRange("A13").values = [["Dates by provider"]];
  sheet.getRange("A14").values = [[
    "VirusTotal analysis · SecurityTrails registration · AbuseIPDB last report · BuiltWith last index",
  ]];
  sheet.getRange("A16").values = [["API documentation"]];
  rows.forEach((row, index) => {
    sheet.getCell(16 + index, 0).values = [[row.name]];
    sheet.getCell(16 + index, 1).values = [[row.docs]];
  });

  sheet.getRange("A2:G21").format.font = { name: "Arial", size: 10, color: "#172F46" };
  sheet.getRange("A2").format.font = { name: "Arial", size: 16, bold: true, color: "#172F46" };
  sheet.getRange("A3").format.font = { name: "Arial", size: 10, bold: true, color: context.demo ? "#864600" : "#305F55" };
  sheet.getRange("A13").format.font.bold = true;
  sheet.getRange("A16").format.font.bold = true;
  sheet.getRange("B17:B21").format.font.color = "#315E8D";
  const widths = [126, 165, 200, 108, 280, 143, 300];
  widths.forEach((width, index) => { sheet.getCell(0, index).format.columnWidthPx = width; });
  sheet.getRange("A2:G2").format.rowHeightPx = 30;
  sheet.getRange("A3:G4").format.rowHeightPx = 22;
  sheet.getRange("A6:G6").format = {
    fill: "#264361", font: { name: "Arial", size: 10, color: "#FFFFFF", bold: true },
    horizontalAlignment: "center", verticalAlignment: "center", rowHeight: 25,
  };
  sheet.getRange("A7:G11").format.wrapText = true;
  sheet.getRange("A7:G11").format.verticalAlignment = "center";
  sheet.getRange("A7:G11").format.rowHeightPx = 78;
  sheet.getRange("F7:F11").setNumberFormat("yyyy-mm-dd");
  sheet.getRange("F7:F11").format.horizontalAlignment = "center";
  for (const number of [8, 10]) sheet.getRange(`A${number}:G${number}`).format.fill = "#F0F4F8";
  rows.forEach((row, index) => {
    if (row.status === "Retrieved") return;
    sheet.getCell(6 + index, 3).format.fill = row.status === "Sample" ? "#FFF0D6" : "#FBE3DE";
  });

  workbook.recalculate();
  await mkdir(dirname(output), { recursive: true });
  const staging = await mkdtemp(resolve(dirname(output), ".osint-"));
  const temporary = resolve(staging, "report.xlsx");
  try {
    const file = await SpreadsheetFile.exportXlsx(workbook);
    await file.save(temporary);
    await rename(temporary, output);
  } finally {
    await rm(temporary, { force: true });
    await rm(`${temporary}.inspect.ndjson`, { force: true });
    await rmdir(staging);
  }
}

async function main() {
  const { values, positionals } = parseArgs({
    allowPositionals: true,
    options: {
      help: { type: "boolean", short: "h" },
      demo: { type: "boolean" },
      output: { type: "string", short: "o" },
      "registration-domain": { type: "string" },
    },
  });
  if (values.help) {
    console.log("Usage: node osint.mjs <website> [-o report.xlsx] [--registration-domain domain]");
    console.log("       node osint.mjs --demo [-o sample.xlsx]");
    return;
  }
  if (positionals.length !== (values.demo ? 0 : 1) || (values.demo && values["registration-domain"])) {
    throw new Error("Pass one website or use --demo. See --help.");
  }
  const host = values.demo ? demoHost : websiteHost(positionals[0]);
  const registration = values["registration-domain"] ? websiteHost(values["registration-domain"]) : host;
  if (registration !== host && !host.endsWith(`.${registration}`)) {
    throw new Error("The registration domain must match the website or be one of its parent domains.");
  }
  const output = resolve(values.output ?? (values.demo ? "OSINT_Sample.xlsx" : `OSINT_${host}.xlsx`));
  if (extname(output).toLowerCase() !== ".xlsx") throw new Error("The output filename must end in .xlsx.");
  const needsIP = process.env.ABUSEIPDB_API_KEY?.trim() || process.env.IPINFO_TOKEN?.trim();
  const ip = values.demo ? demoIP : needsIP ? await sampleAddress(host) : null;
  const timestamp = new Date().toISOString().slice(0, 16).replace("T", " ");
  const context = { host, registration, ip, timestamp, demo: values.demo };
  const rows = await Promise.all(providers.map(provider => lookup(provider, context)));
  await exportReport(context, rows, output);
  rows.forEach(row => console.log(`${row.name}: ${row.status}`));
  console.log(`Saved ${output}`);
  if (rows.some(row => !["Retrieved", "Sample", "No record", "No data"].includes(row.status))) {
    process.exitCode = 2;
  }
}

main().catch(error => {
  console.error(error.code === "ERR_MODULE_NOT_FOUND" || error.code === "MODULE_NOT_FOUND"
    ? "Set ARTIFACT_MODULES to the Codex bundled node_modules directory. See README.md."
    : error.message);
  process.exitCode = 1;
});
