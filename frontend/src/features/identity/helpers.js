// Pure helpers for the identity pages (account security and identity admin).
// They have no Vue or browser imports so they can be unit-tested with `node --test`.

// PAT_SCOPES describes what a personal access token can be allowed to do. read
// is always included by the server and cannot be switched off.
export const PAT_SCOPES = [
  { id: 'read', label: 'Read', help: 'List and inspect containers, images, logs and settings. Always included.', locked: true },
  { id: 'write', label: 'Write', help: 'Start, stop, restart and delete things, deploy stacks, change settings.' },
  { id: 'exec', label: 'Exec', help: 'Run commands inside containers and write files into them.' },
];

export const PAT_EXPIRY_OPTIONS = [
  { days: 7, label: '7 days' },
  { days: 30, label: '30 days' },
  { days: 90, label: '90 days (default)' },
  { days: 180, label: '180 days' },
  { days: 365, label: '1 year (maximum)' },
];

export const MAX_ALLOWED_NETWORKS = 16;

// scopesFromSelection turns the checkbox state into the list the API expects.
export function scopesFromSelection(selected) {
  return ['read', 'write', 'exec'].filter((s) => s === 'read' || selected[s] === true);
}

// splitEntries splits free text on newlines, commas, semicolons and whitespace,
// drops empties and removes duplicates while keeping the order.
export function splitEntries(text) {
  const seen = new Set();
  const out = [];
  for (const part of String(text ?? '').split(/[\s,;]+/)) {
    const entry = part.trim();
    if (entry && !seen.has(entry)) {
      seen.add(entry);
      out.push(entry);
    }
  }
  return out;
}

// parseNetworks reads an IP allow-list box. It only catches obvious mistakes;
// the server validates every entry strictly.
export function parseNetworks(text) {
  const entries = splitEntries(text);
  const errors = [];
  if (entries.length > MAX_ALLOWED_NETWORKS) errors.push(`At most ${MAX_ALLOWED_NETWORKS} networks are allowed.`);
  for (const entry of entries) {
    if (!/^[0-9a-fA-F:.]+(\/\d{1,3})?$/.test(entry)) errors.push(`"${entry}" is not an IP address or CIDR range.`);
    else if (/\/0+$/.test(entry)) errors.push(`"${entry}" would allow every address; leave the list empty instead.`);
  }
  return { entries, errors };
}

// parseDomains reads a list of email domains, lower-cased and deduplicated.
export function parseDomains(text) {
  return splitEntries(String(text ?? '').toLowerCase());
}

const DAY_MS = 86_400_000;

// expiryState summarises a token's expiry for the list: a label and a badge level.
export function expiryState(token, now = Date.now()) {
  if (!token.expires_at) return { label: 'Never expires', level: 'warning' };
  const ms = Date.parse(token.expires_at) - now;
  if (Number.isNaN(ms)) return { label: '', level: 'dim' };
  if (ms <= 0) return { label: 'Expired', level: 'error' };
  const days = Math.ceil(ms / DAY_MS);
  if (days <= 1) return { label: 'Expires within a day', level: 'warning' };
  return { label: `Expires in ${days} days`, level: days <= 7 ? 'warning' : 'success' };
}

// describeUserAgent reduces a User-Agent string to "Browser on System".
export function describeUserAgent(ua) {
  const s = String(ua ?? '');
  if (!s) return 'Unknown device';
  const browser = /Edg\//.test(s) ? 'Edge' : /OPR\/|Opera/.test(s) ? 'Opera' : /Firefox\//.test(s) ? 'Firefox'
    : /Chrome\//.test(s) ? 'Chrome' : /Safari\//.test(s) ? 'Safari' : /curl\//i.test(s) ? 'curl' : '';
  const system = /Windows/.test(s) ? 'Windows' : /Android/.test(s) ? 'Android' : /iPhone|iPad|iOS/.test(s) ? 'iOS'
    : /Mac OS X|Macintosh/.test(s) ? 'macOS' : /Linux|X11/.test(s) ? 'Linux' : '';
  if (browser && system) return `${browser} on ${system}`;
  return browser || system || s.slice(0, 40);
}

const AUTH_METHOD_LABELS = { pwd: 'Password', mfa: 'Password + 2FA', oidc: 'Single sign-on', google: 'Google', legacy: 'Earlier session', pat: 'Access token' };

export function authMethodLabel(method) {
  return AUTH_METHOD_LABELS[method] || 'Unknown';
}

// groupSecret shows a base32 secret in groups of four so it is easy to type.
export function groupSecret(secret) {
  return String(secret ?? '').replace(/\s+/g, '').replace(/(.{4})/g, '$1 ').trim();
}

// recoveryCodesText builds the downloadable text file for a set of recovery codes.
export function recoveryCodesText(codes, account, now = new Date()) {
  return [
    `LightHouse recovery codes for ${account}`,
    `Created ${now.toISOString().slice(0, 10)}`,
    '',
    'Each code works once. Keep them somewhere safe; they are the only way in if you lose your authenticator.',
    '',
    ...codes,
    '',
  ].join('\n');
}

// buildMcpConfig builds the MCP client configuration snippet for a token (or a
// placeholder) pointing at the given origin.
export function buildMcpConfig(origin, token = '<YOUR_TOKEN>') {
  return JSON.stringify({
    mcpServers: {
      'lighthouse-mcp': {
        command: 'npx',
        args: ['-y', 'mcp-remote', `${origin}/api/mcp/sse`, '--transport', 'sse-only', '--header', 'Authorization:${AUTH_HEADER}'],
        env: { AUTH_HEADER: `Bearer ${token}` },
      },
    },
  }, null, 2);
}

// settingsToForm copies the settings the API returned into an editable form.
export function settingsToForm(view) {
  const o = view?.oidc ?? {};
  return {
    requireMfaForAdmins: !!view?.require_mfa_for_admins,
    localLoginDisabled: !!view?.local_login_disabled,
    publicUrl: view?.public_url ?? '',
    oidc: {
      enabled: !!o.enabled,
      name: o.name ?? '',
      issuer: o.issuer ?? '',
      clientId: o.client_id ?? '',
      clientSecret: '',
      clearClientSecret: false,
      hasClientSecret: !!o.has_client_secret,
      scopes: o.scopes ?? 'openid email profile',
      groupsClaim: o.groups_claim ?? 'groups',
      allowedEmailDomains: (o.allowed_email_domains ?? []).join('\n'),
      autoProvision: !!o.auto_provision,
      defaultRoleTemplate: o.default_role_template ? String(o.default_role_template) : '',
      groupTeamMap: (o.group_team_map ?? []).map((m) => ({ group: m.group, teamId: String(m.team_id) })),
    },
  };
}

// formToSettings builds the PUT body. An empty client secret is left out so the
// stored one is kept; rows of the group mapping that are not complete are dropped.
export function formToSettings(form) {
  const o = form.oidc;
  const oidc = {
    enabled: o.enabled,
    name: o.name.trim(),
    issuer: o.issuer.trim(),
    client_id: o.clientId.trim(),
    scopes: o.scopes.trim(),
    groups_claim: o.groupsClaim.trim(),
    allowed_email_domains: parseDomains(o.allowedEmailDomains),
    auto_provision: o.autoProvision,
    default_role_template: o.defaultRoleTemplate ? Number(o.defaultRoleTemplate) : 0,
    group_team_map: o.groupTeamMap
      .filter((m) => m.group.trim() && m.teamId)
      .map((m) => ({ group: m.group.trim(), team_id: Number(m.teamId) })),
  };
  if (o.clearClientSecret) oidc.clear_client_secret = true;
  else if (o.clientSecret) oidc.client_secret = o.clientSecret;
  return {
    require_mfa_for_admins: form.requireMfaForAdmins,
    local_login_disabled: o.enabled ? !!form.localLoginDisabled : false,
    public_url: form.publicUrl.trim(),
    oidc,
  };
}

// mergeUserStatus joins the admin user list with the identity status rows.
export function mergeUserStatus(users, statuses) {
  const byId = new Map((statuses ?? []).map((s) => [s.id, s]));
  return (users ?? []).map((u) => ({
    ...u,
    identity: byId.get(u.id) ?? { mfa_enabled: false, active_sessions: 0, has_password: true, sso_linked: false, locked_until: null },
  }));
}
