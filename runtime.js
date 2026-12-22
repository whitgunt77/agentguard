// runtime.js — Browser runtime with consent, execution bounds & BYOK isolation
import { validateManifest, auditNetwork } from "./validator.js";

const STORAGE_KEY = "agentguard_byok_profile";

export function loadByokProfile() {
  try {
    return JSON.parse(localStorage.getItem(STORAGE_KEY) || "null");
  } catch {
    return null;
  }
}

export function saveByokProfile(profile) {
  localStorage.setItem(STORAGE_KEY, JSON.stringify(profile));
}

export function clearByokProfile() {
  localStorage.removeItem(STORAGE_KEY);
}

/**
 * Resolves a peer network URL of the form <siteBase>/<networkName>
 * per MVP Profile 0.3 Section 3.2.
 */
export function resolvePeerBase(peerUrl) {
  const url = new URL(peerUrl, window.location.href);
  const parts = url.pathname.split("/").filter(Boolean);
  const networkName = parts.pop();
  const basePath = parts.length ? `/${parts.join("/")}/` : "/";
  const manifestUrl = `${url.origin}${basePath}agent-manifest.json`;
  return {
    origin: url.origin,
    baseUrl: `${url.origin}${basePath}`,
    manifestUrl,
    networkName,
  };
}

export async function runAudit(peerUrl, { onLog, askConsent }) {
  const target = resolvePeerBase(peerUrl);
  onLog(
    "security_lead",
    `Parsed peer target: ${target.networkName} at ${target.origin}`,
  );

  // 1. Consent gate before contacting peer origin
  const approved = await askConsent(
    target.origin,
    `Fetch ${target.manifestUrl} and its network JSON`,
  );
  if (!approved) {
    onLog("security_lead", `DENIED by user consent policy: ${target.origin}`);
    return {
      verdict: "DENIED",
      issues: [
        {
          severity: "FAIL",
          agent: "consent",
          msg: "User denied origin contact.",
        },
      ],
      target,
    };
  }

  // 2. Fetch manifest (credentials: "omit" ensures no cookies/keys leak to peer)
  onLog(
    "spec_validator",
    `Fetching ${target.manifestUrl} (credentials omitted, BYOK isolated)...`,
  );
  const mRes = await fetch(target.manifestUrl, { credentials: "omit" });
  if (!mRes.ok) throw new Error(`Manifest fetch failed: HTTP ${mRes.status}`);
  const manifest = await mRes.json();

  const manifestIssues = validateManifest(manifest);
  const entry = (manifest.networks || []).find(
    (n) => n.name === target.networkName,
  );
  if (!entry) {
    return {
      verdict: "FAIL",
      issues: [
        ...manifestIssues,
        {
          severity: "FAIL",
          agent: "spec_validator",
          msg: `Network '${target.networkName}' not found in manifest.`,
        },
      ],
      target,
    };
  }

  // 3. Fetch resolved network JSON
  const netUrl = new URL(entry.hocon, target.baseUrl).href;
  onLog("spec_validator", `Fetching network definition: ${netUrl}`);
  const nRes = await fetch(netUrl, { credentials: "omit" });
  if (!nRes.ok)
    throw new Error(`Network JSON fetch failed: HTTP ${nRes.status}`);
  const networkDef = await nRes.json();

  // 4. Delegate to specialist checks
  onLog(
    "injection_auditor",
    "Scanning peer agent instructions for indirect prompt injections...",
  );
  onLog(
    "privacy_inspector",
    "Checking sly_data deny-by-default & BYOK isolation...",
  );
  const netIssues = auditNetwork(networkDef, entry.front_man);
  const allIssues = [...manifestIssues, ...netIssues];

  // 5. Optional live LLM summary via visitor's BYOK router ONLY (never sent to peer)
  let llmSummary = null;
  const byok = loadByokProfile();
  if (byok?.baseUrl && byok?.apiKey && byok?.model) {
    onLog(
      "security_lead",
      `Requesting synthesis from visitor BYOK router (${byok.model})...`,
    );
    try {
      const r = await fetch(
        `${byok.baseUrl.replace(/\/$/, "")}/chat/completions`,
        {
          method: "POST",
          headers: {
            "Content-Type": "application/json",
            Authorization: `Bearer ${byok.apiKey}`,
          },
          body: JSON.stringify({
            model: byok.model,
            messages: [
              {
                role: "system",
                content:
                  "You are AgentGuard security_lead. Summarize the audit findings concisely in 2-3 sentences.",
              },
              {
                role: "user",
                content: JSON.stringify({
                  target: target.networkName,
                  issues: allIssues,
                }),
              },
            ],
          }),
        },
      );
      if (r.ok) {
        const data = await r.json();
        llmSummary = data.choices?.[0]?.message?.content || null;
      }
    } catch (err) {
      onLog("security_lead", `BYOK router call failed: ${err.message}`);
    }
  }

  const hasFail = allIssues.some((i) => i.severity === "FAIL");
  const hasWarn = allIssues.some((i) => i.severity === "WARN");
  const verdict = hasFail ? "FAIL" : hasWarn ? "WARN" : "PASS";
  onLog(
    "security_lead",
    `Audit complete. Verdict: ${verdict} (${allIssues.length} finding(s)).`,
  );

  return { verdict, issues: allIssues, llmSummary, target, networkDef };
}
