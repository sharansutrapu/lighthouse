// Pure helpers for the Fleet / Nodes management view.
// Mirrors the hub backend's node-id, label, posture and spoke-enrolment rules
// without touching Vue, the DOM or the network so it can be unit-tested cleanly.

export const NODE_NAME_PATTERN = /^[A-Za-z0-9][A-Za-z0-9._-]{0,62}$/;
export const LABEL_KEY_PATTERN = /^[A-Za-z0-9][A-Za-z0-9._-]{0,39}$/;
export const LABEL_VALUE_PATTERN = /^[A-Za-z0-9._-]{0,63}$/;
export const MAX_NODE_LABELS = 20;
export const MAX_NOTE_LENGTH = 200;
export const MAX_DISPLAY_NAME_LENGTH = 64;
export const DEFAULT_SPOKE_IMAGE = "ghcr.io/lighthouse/lighthouse:latest";

export function validateNodeName(raw, hubNodeId = "") {
  const name = typeof raw === "string" ? raw.trim() : "";
  if (!name) return "Node name is required.";
  if (!NODE_NAME_PATTERN.test(name)) {
    return "Node name must be 1-63 characters: letters, digits, '.', '_' or '-', starting with a letter or digit.";
  }
  if (name.toLowerCase() === "local" || (hubNodeId && name.toLowerCase() === String(hubNodeId).trim().toLowerCase())) {
    return "That node name is reserved for the hub.";
  }
  return "";
}

export function validateNote(raw) {
  const note = typeof raw === "string" ? raw.trim() : "";
  if (note.length > MAX_NOTE_LENGTH) {
    return `Note must be at most ${MAX_NOTE_LENGTH} characters.`;
  }
  return "";
}

export function validateDisplayName(raw) {
  const name = typeof raw === "string" ? raw.trim() : "";
  if (name.length > MAX_DISPLAY_NAME_LENGTH) {
    return `Display name must be at most ${MAX_DISPLAY_NAME_LENGTH} characters.`;
  }
  for (let i = 0; i < name.length; i++) {
    const code = name.charCodeAt(i);
    if (code < 0x20 || code === 0x7f) {
      return "Display name must contain only printable characters.";
    }
  }
  return "";
}

export function parseLabelsInput(text) {
  if (typeof text !== "string" || !text.trim()) {
    return { labels: {}, error: "" };
  }
  const labels = {};
  const entries = text
    .split(/[\n,]+/)
    .map((part) => part.trim())
    .filter(Boolean);

  for (const entry of entries) {
    const eq = entry.indexOf("=");
    const key = (eq === -1 ? entry : entry.slice(0, eq)).trim();
    const value = (eq === -1 ? "" : entry.slice(eq + 1)).trim();
    if (!LABEL_KEY_PATTERN.test(key)) {
      return {
        labels: null,
        error: `Label key "${key}" must be 1-40 characters: letters, digits, '.', '_' or '-'.`,
      };
    }
    if (!LABEL_VALUE_PATTERN.test(value)) {
      return {
        labels: null,
        error: `Label "${key}" value must be at most 63 characters: letters, digits, '.', '_' or '-'.`,
      };
    }
    labels[key] = value;
  }
  if (Object.keys(labels).length > MAX_NODE_LABELS) {
    return { labels: null, error: `At most ${MAX_NODE_LABELS} labels are allowed.` };
  }
  return { labels, error: "" };
}

export function formatLabelsText(labels) {
  return labelEntries(labels)
    .map(({ key, value }) => (value === "" ? key : `${key}=${value}`))
    .join(", ");
}

export function labelEntries(labels) {
  if (!labels || typeof labels !== "object" || Array.isArray(labels)) return [];
  return Object.keys(labels)
    .sort((a, b) => a.localeCompare(b))
    .map((key) => ({ key, value: labels[key] == null ? "" : String(labels[key]) }));
}

export function collectNodeLabels(nodes) {
  const seen = new Set();
  for (const node of Array.isArray(nodes) ? nodes : []) {
    for (const { key, value } of labelEntries(node?.labels)) {
      seen.add(value === "" ? key : `${key}=${value}`);
    }
  }
  return [...seen].sort((a, b) => a.localeCompare(b));
}

export function nodeMatchesLabel(node, labelFilter) {
  const query = typeof labelFilter === "string" ? labelFilter.trim() : "";
  if (!query) return true;
  const labels = node?.labels;
  if (!labels || typeof labels !== "object") return false;

  const eq = query.indexOf("=");
  if (eq !== -1) {
    const key = query.slice(0, eq).trim();
    const val = query.slice(eq + 1).trim();
    return Object.prototype.hasOwnProperty.call(labels, key) && String(labels[key]) === val;
  }
  if (Object.prototype.hasOwnProperty.call(labels, query)) {
    return true;
  }
  const needle = query.toLowerCase();
  return labelEntries(labels).some(({ key, value }) => `${key}=${value}`.toLowerCase().includes(needle));
}

export function filterNodes(nodes, { label = "", search = "", status = "all" } = {}) {
  const list = Array.isArray(nodes) ? nodes : [];
  const q = typeof search === "string" ? search.trim().toLowerCase() : "";

  return list.filter((node) => {
    if (!node) return false;
    if (status === "online" && !node.connected) return false;
    if (status === "offline" && node.connected) return false;
    if (status === "maintenance" && !node.maintenance) return false;
    if (!nodeMatchesLabel(node, label)) return false;
    if (q) {
      const hay = [
        node.id || "",
        node.display_name || "",
        node.last_ip || "",
        node.version || "",
        formatLabelsText(node.labels),
      ]
        .join(" ")
        .toLowerCase();
      if (!hay.includes(q)) return false;
    }
    return true;
  });
}

export function summarizeNodes(nodes) {
  const list = Array.isArray(nodes) ? nodes : [];
  let connected = 0;
  let offline = 0;
  let maintenance = 0;
  let workloads = 0;
  for (const node of list) {
    if (!node) continue;
    if (node.connected) connected++;
    else offline++;
    if (node.maintenance) maintenance++;
    workloads += Number(node.container_count) || 0;
  }
  return { total: list.length, connected, offline, maintenance, workloads };
}

export function formatLastSeen(node) {
  if (!node) return "Never";
  if (node.role === "hub") return "Now";
  if (!node.last_seen) return "Never";
  const parsed = new Date(node.last_seen);
  if (Number.isNaN(parsed.getTime()) || parsed.getUTCFullYear() <= 1970) {
    return "Never";
  }
  return parsed.toLocaleString();
}

export function nodeAuthBadge(node) {
  if (!node || node.role === "hub") return null;
  if (node.auth_method === "shared") {
    return {
      label: "Shared token",
      tone: "warning",
      title: "Authenticated with the legacy shared HUB_TOKEN. Enrol a per-node token to isolate this spoke.",
    };
  }
  if (node.auth_method === "node_token" || node.token_enrolled) {
    return {
      label: "Per-node token",
      tone: "success",
      title: "Authenticated with a per-node enrolment token.",
    };
  }
  return null;
}

export function spokePolicySummary(policy) {
  if (!policy || typeof policy !== "object") return [];
  const order = ["start", "stop", "restart", "remove", "shell"];
  const keys = Object.keys(policy).sort((a, b) => {
    const ia = order.indexOf(a);
    const ib = order.indexOf(b);
    if (ia !== -1 && ib !== -1) return ia - ib;
    if (ia !== -1) return -1;
    if (ib !== -1) return 1;
    return a.localeCompare(b);
  });
  return keys.map((action) => ({ action, allowed: Boolean(policy[action]) }));
}

export function isInsecureHubUrl(hubUrl) {
  if (typeof hubUrl !== "string") return false;
  const trimmed = hubUrl.trim().toLowerCase();
  return trimmed.startsWith("http://") || trimmed.startsWith("ws://");
}

function shellQuote(value) {
  return `'${String(value).replace(/'/g, `'\\''`)}'`;
}

// yamlScalar leaves plain values alone and double-quotes anything that YAML
// could misread (spaces, '#', leading '-', ': ' ...).
function yamlScalar(value) {
  const text = String(value);
  return /^[A-Za-z0-9_./@%+=][A-Za-z0-9_./:@%+=-]*$/.test(text) && !/:$/.test(text) ? text : JSON.stringify(text);
}

export function buildSpokeSnippets({ nodeName, token, hubUrl = "", image = DEFAULT_SPOKE_IMAGE }) {
  const cleanName = (nodeName || "spoke-1").trim();
  const cleanToken = (token || "").trim();
  const cleanHub = (hubUrl || "https://lighthouse-hub.example.com").trim().replace(/\/+$/, "");
  const cleanImage = (image || DEFAULT_SPOKE_IMAGE).trim();
  const insecure = isInsecureHubUrl(cleanHub);

  const runLines = [
    "docker run -d \\",
    `  --name ${shellQuote(`lighthouse-spoke-${cleanName}`)} \\`,
    "  --restart unless-stopped \\",
    "  -e LIGHTHOUSE_MODE=spoke \\",
    `  -e NODE_ID=${shellQuote(cleanName)} \\`,
    `  -e HUB_URL=${shellQuote(cleanHub)} \\`,
    `  -e HUB_TOKEN=${shellQuote(cleanToken)} \\`,
  ];
  if (insecure) {
    runLines.push("  -e HUB_ALLOW_INSECURE_WS=true \\");
  }
  runLines.push(
    "  -v /var/run/docker.sock:/var/run/docker.sock \\",
    "  -v lighthouse-spoke-data:/app/data \\",
    `  ${cleanImage}`
  );

  const composeLines = [
    "services:",
    "  lighthouse-spoke:",
    `    image: ${yamlScalar(cleanImage)}`,
    `    container_name: ${yamlScalar(`lighthouse-spoke-${cleanName}`)}`,
    "    restart: unless-stopped",
    "    environment:",
    "      LIGHTHOUSE_MODE: spoke",
    `      NODE_ID: ${yamlScalar(cleanName)}`,
    `      HUB_URL: ${yamlScalar(cleanHub)}`,
    `      HUB_TOKEN: ${yamlScalar(cleanToken)}`,
  ];
  if (insecure) {
    composeLines.push("      HUB_ALLOW_INSECURE_WS: \"true\"");
  }
  composeLines.push(
    "    volumes:",
    "      - /var/run/docker.sock:/var/run/docker.sock",
    "      - lighthouse-spoke-data:/app/data",
    "",
    "volumes:",
    "  lighthouse-spoke-data:"
  );

  return {
    insecureWs: insecure,
    dockerRun: runLines.join("\n"),
    compose: composeLines.join("\n"),
  };
}
