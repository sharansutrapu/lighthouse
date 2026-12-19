// Pure helpers for ContainerTable: sorting, compose-stack grouping,
// health/ports/IP extraction, bulk-action planning, and preference storage.

export const DEFAULT_TABLE_PREFS = {
  sortKey: 'name',
  sortDir: 'asc',
  groupByStack: false,
  columns: {
    health: false,
    ports: false,
    ip: false,
    created: true,
  },
};

export function containerKey(c, fallbackNodeId = 'local') {
  return `${c?.node_id || fallbackNodeId || 'local'}:${c?.id || c?.name || ''}`;
}

export function extractHealthStatus(c) {
  const raw = String(c?.health || c?.status || '').toLowerCase();
  if (raw.includes('(healthy)') || raw === 'healthy') {
    return { label: 'Healthy', tone: 'success' };
  }
  if (raw.includes('(unhealthy)') || raw === 'unhealthy') {
    return { label: 'Unhealthy', tone: 'error' };
  }
  if (raw.includes('health: starting') || raw === 'starting') {
    return { label: 'Starting', tone: 'warning' };
  }
  return { label: 'None', tone: 'muted' };
}

export function extractPortsSummary(c) {
  if (!c) return '—';
  const results = [];

  if (Array.isArray(c.ports)) {
    for (const p of c.ports) {
      if (p?.PublicPort && p?.PrivatePort) {
        results.push(`${p.PublicPort}→${p.PrivatePort}/${p.Type || 'tcp'}`);
      } else if (p?.PrivatePort) {
        results.push(`${p.PrivatePort}/${p.Type || 'tcp'}`);
      }
    }
  } else if (c.networks?.Ports && typeof c.networks.Ports === 'object') {
    for (const [containerPort, bindings] of Object.entries(c.networks.Ports)) {
      if (Array.isArray(bindings) && bindings.length > 0) {
        for (const b of bindings) {
          if (b?.HostPort) {
            results.push(`${b.HostPort}→${containerPort}`);
          }
        }
      } else {
        results.push(containerPort);
      }
    }
  }

  if (results.length === 0) return '—';
  const unique = [...new Set(results)];
  if (unique.length <= 2) return unique.join(', ');
  return `${unique.slice(0, 2).join(', ')} +${unique.length - 2}`;
}

export function extractIPAddress(c) {
  if (!c) return '—';
  if (c.ip) return String(c.ip);
  const netSettings = c.networks;
  if (!netSettings || typeof netSettings !== 'object') return '—';
  if (netSettings.IPAddress) return String(netSettings.IPAddress);
  if (netSettings.Networks && typeof netSettings.Networks === 'object') {
    for (const net of Object.values(netSettings.Networks)) {
      if (net?.IPAddress) return String(net.IPAddress);
    }
  }
  return '—';
}

export function extractStackName(c) {
  if (!c) return '';
  return (
    c.labels?.['com.docker.compose.project'] ||
    c.project ||
    c.stack ||
    ''
  ).trim();
}

// compareText orders strings case-insensitively with embedded numbers compared
// by value, so "web-2" sorts before "web-10" and "10.0.0.2" before "10.0.0.10".
function compareText(a, b) {
  return String(a || '').localeCompare(String(b || ''), undefined, { numeric: true, sensitivity: 'base' });
}

export function sortContainers(list, sortKey = 'name', sortDir = 'asc') {
  const dir = sortDir === 'desc' ? -1 : 1;
  return [...(list || [])].sort((a, b) => {
    if (a.is_platform && !b.is_platform) return -1;
    if (!a.is_platform && b.is_platform) return 1;

    let cmp = 0;
    switch (sortKey) {
      case 'node':
        cmp = compareText(a.node_id, b.node_id);
        break;
      case 'image':
        cmp = compareText(a.image, b.image);
        break;
      case 'created':
        cmp = (Number(a.created) || 0) - (Number(b.created) || 0);
        break;
      case 'status':
        cmp = compareText(a.status, b.status);
        break;
      case 'state':
        cmp = compareText(a.state, b.state);
        break;
      case 'health':
        cmp = compareText(extractHealthStatus(a).label, extractHealthStatus(b).label);
        break;
      case 'ip':
        cmp = compareText(extractIPAddress(a), extractIPAddress(b));
        break;
      case 'name':
      default:
        cmp = compareText(a.name, b.name);
        break;
    }

    if (cmp !== 0) return cmp * dir;
    return compareText(a.name, b.name);
  });
}

export function groupContainersByStack(list, standaloneLabel = 'Standalone') {
  const groups = new Map();
  for (const c of list || []) {
    const stack = extractStackName(c);
    const key = stack || standaloneLabel;
    if (!groups.has(key)) {
      groups.set(key, {
        stack: key,
        isStandalone: !stack,
        containers: [],
      });
    }
    groups.get(key).containers.push(c);
  }

  return [...groups.values()].sort((a, b) => {
    if (a.isStandalone && !b.isStandalone) return 1;
    if (!a.isStandalone && b.isStandalone) return -1;
    return a.stack.localeCompare(b.stack);
  });
}

export function planBulkAction(selectedContainers, action, perms = {}) {
  const eligible = [];
  const skipped = [];

  const canAct = {
    start: Boolean(perms.canStart),
    stop: Boolean(perms.canStop),
    restart: Boolean(perms.canRestart),
    remove: Boolean(perms.canDelete),
  }[action];

  for (const c of selectedContainers || []) {
    if (!c) continue;
    if (!canAct) {
      skipped.push({ container: c, reason: 'Missing permission' });
      continue;
    }
    if (c.capabilities?.actions === false) {
      skipped.push({ container: c, reason: 'Remote actions unsupported' });
      continue;
    }
    if (c.is_platform && (action === 'stop' || action === 'remove')) {
      skipped.push({ container: c, reason: 'Platform container protected' });
      continue;
    }
    if (action === 'start' && c.state === 'running') {
      skipped.push({ container: c, reason: 'Already running' });
      continue;
    }
    if (action === 'stop' && c.state !== 'running') {
      skipped.push({ container: c, reason: 'Already stopped' });
      continue;
    }
    eligible.push(c);
  }

  return { action, eligible, skipped };
}

export function loadTablePrefs(storage, key) {
  const defaults = {
    ...DEFAULT_TABLE_PREFS,
    columns: { ...DEFAULT_TABLE_PREFS.columns },
  };
  if (!storage || typeof storage.getItem !== 'function') return defaults;
  try {
    const raw = storage.getItem(key);
    if (!raw) return defaults;
    const parsed = JSON.parse(raw);
    if (!parsed || typeof parsed !== 'object') return defaults;
    return {
      sortKey: typeof parsed.sortKey === 'string' ? parsed.sortKey : defaults.sortKey,
      sortDir: parsed.sortDir === 'desc' ? 'desc' : 'asc',
      groupByStack: Boolean(parsed.groupByStack),
      columns: {
        ...defaults.columns,
        ...(parsed.columns && typeof parsed.columns === 'object' ? parsed.columns : {}),
      },
    };
  } catch {
    return defaults;
  }
}

export function saveTablePrefs(storage, key, prefs) {
  if (!storage || typeof storage.setItem !== 'function') return;
  try {
    storage.setItem(key, JSON.stringify(prefs));
  } catch {
    // ignore storage quota errors
  }
}
