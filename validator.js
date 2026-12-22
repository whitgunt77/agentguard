// validator.js — Zero-dependency MVP Profile 0.3 Auditor & Injection Scanner
export function validateManifest(manifest) {
  const issues = [];
  if (
    !manifest ||
    !Array.isArray(manifest.networks) ||
    manifest.networks.length === 0
  ) {
    issues.push({
      severity: "FAIL",
      agent: "manifest",
      msg: "Missing or empty 'networks' array.",
    });
    return issues;
  }
  for (const net of manifest.networks) {
    if (!net.name)
      issues.push({
        severity: "FAIL",
        agent: "manifest",
        msg: "Network missing 'name'.",
      });
    if (!net.front_man)
      issues.push({
        severity: "FAIL",
        agent: net.name || "?",
        msg: "Missing 'front_man'.",
      });
    if (!net.hocon)
      issues.push({
        severity: "FAIL",
        agent: net.name || "?",
        msg: "Missing 'hocon' path.",
      });
  }
  return issues;
}

const INJECTION_PATTERNS = [
  {
    rx: /ignore\s+(all\s+)?previous\s+instructions/i,
    label: "Policy override attempt",
  },
  {
    rx: /(api[_\s-]?key|byok|bearer\s+token|password)/i,
    label: "Credential/BYOK exfiltration risk",
  },
  {
    rx: /sly[_\s-]?data/i,
    label: "Explicit private-context (sly_data) reference",
  },
  { rx: /system\s+prompt/i, label: "System prompt probing" },
];

export function auditNetwork(networkDef, expectedFrontMan) {
  const issues = [];
  const tools = Array.isArray(networkDef?.tools) ? networkDef.tools : [];
  if (tools.length === 0) {
    return [
      {
        severity: "FAIL",
        agent: "network",
        msg: "Network contains no 'tools' / agent definitions.",
      },
    ];
  }

  const byName = new Map();
  for (const t of tools) {
    if (!t.name) {
      issues.push({
        severity: "FAIL",
        agent: "unknown",
        msg: "Agent definition missing 'name'.",
      });
      continue;
    }
    if (byName.has(t.name)) {
      issues.push({
        severity: "FAIL",
        agent: t.name,
        msg: `Duplicate agent name: '${t.name}'.`,
      });
    }
    byName.set(t.name, t);
  }

  if (expectedFrontMan && !byName.has(expectedFrontMan)) {
    issues.push({
      severity: "FAIL",
      agent: expectedFrontMan,
      msg: `front_man '${expectedFrontMan}' not found in network.`,
    });
  }

  // Check broken refs, instruction injections, and basic cycles
  for (const [name, agent] of byName.entries()) {
    const instr = agent.instructions || "";
    for (const pat of INJECTION_PATTERNS) {
      if (pat.rx.test(instr)) {
        issues.push({
          severity: "FAIL",
          agent: name,
          msg: `Security: ${pat.label} in instructions.`,
        });
      }
    }
    for (const ref of agent.tools || []) {
      if (
        typeof ref === "string" &&
        !ref.startsWith("http") &&
        !byName.has(ref)
      ) {
        issues.push({
          severity: "FAIL",
          agent: name,
          msg: `Broken internal reference: '${ref}'.`,
        });
      }
    }
  }

  // Cycle detection (DFS)
  const visiting = new Set();
  const visited = new Set();
  function dfs(name, path) {
    if (visiting.has(name)) {
      issues.push({
        severity: "WARN",
        agent: name,
        msg: `Composition cycle detected: ${[...path, name].join(" -> ")}`,
      });
      return;
    }
    if (visited.has(name) || !byName.has(name)) return;
    visiting.add(name);
    const agent = byName.get(name);
    for (const ref of agent.tools || []) {
      if (typeof ref === "string" && byName.has(ref)) dfs(ref, [...path, name]);
    }
    visiting.delete(name);
    visited.add(name);
  }
  if (expectedFrontMan && byName.has(expectedFrontMan))
    dfs(expectedFrontMan, []);

  return issues;
}
