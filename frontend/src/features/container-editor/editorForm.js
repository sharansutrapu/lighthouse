// The editor works on a form model that is friendlier to type into than the
// server's ContainerSpec: command lines are strings, sizes are "512m", lists
// are rows with a stable key. formFromSpec / specFromForm convert between the
// two; specFromForm(formFromSpec(spec)) reproduces the spec, which is what
// lets the editor tell a real change from a re-formatted value.
import {
  joinArgs, splitArgs, parseBytes, formatBytesInput, parseSwap, formatSwapInput,
  parseCPUs, formatCPUs, parseIntField,
} from './editorUnits.js';

// KEEP stands in for the value of a secret variable the server hides. Sending
// it back unchanged means "keep the live value".
export const KEEP = '__KEEP__';

let rowSeq = 0;
const rid = () => `row-${++rowSeq}`;

const LOCKED_LABEL_PREFIXES = ['com.docker.compose.', 'com.docker.swarm.'];
// Labels that Compose or Swarm own: shown, but not editable.
export const isLockedLabel = (key) => LOCKED_LABEL_PREFIXES.some((p) => String(key).startsWith(p));

// looksSecret mirrors the server's rule for hiding an environment value: the
// name contains one of these words. Used only to pick a password input.
export const looksSecret = (key) => /pass|secret|key|token|auth|pwd|db_/i.test(String(key));

const text = (v) => (v == null ? '' : String(v));
const list = (v) => (Array.isArray(v) ? v.map(String) : []);
const numText = (n) => (n ? String(n) : '');
const num = (v) => {
  const n = parseIntField(v);
  return Number.isNaN(n) ? 0 : n;
};

// splitList reads a comma- or whitespace-separated list.
export function splitList(value) {
  return String(value ?? '').split(/[\s,]+/).map((s) => s.trim()).filter(Boolean);
}

export function ownsNetworkNamespace(mode) {
  return mode !== 'host' && mode !== 'none' && !String(mode).startsWith('container:');
}

// ─── row factories ───────────────────────────────────────────────────────────

export const newEnvRow = () => ({ id: rid(), key: '', value: '', masked: false, wasMasked: false });
export const newPortRow = () => ({ id: rid(), host_ip: '', host_port: '', container_port: '', protocol: 'tcp' });
export const newMountRow = () => ({
  id: rid(), type: 'volume', source: '', target: '', read_only: false,
  propagation: '', selinux: '', no_copy: false, options: '',
});
export const newNetworkRow = () => ({ id: rid(), name: '', aliases: '', ipv4: '', ipv6: '' });
export const newPairRow = () => ({ id: rid(), key: '', value: '' });
export const newDeviceRow = () => ({ id: rid(), host_path: '', container_path: '', permissions: 'rwm' });
export const newUlimitRow = () => ({ id: rid(), name: 'nofile', soft: '', hard: '' });

const blank = (row, keys) => keys.every((k) => row[k] === '' || row[k] === false || row[k] == null);

// ─── spec -> form ────────────────────────────────────────────────────────────

function healthFormFromSpec(h) {
  const base = { mode: 'inherit', kind: 'shell', command: '', interval: '', timeout: '', start_period: '', start_interval: '', retries: '' };
  if (!h) return base;
  const test = list(h.test);
  if (test.length === 1 && test[0] === 'NONE') return { ...base, mode: 'none' };
  const out = {
    ...base, mode: 'custom', interval: text(h.interval), timeout: text(h.timeout),
    start_period: text(h.start_period), start_interval: text(h.start_interval), retries: numText(h.retries),
  };
  if (test[0] === 'CMD') {
    out.kind = 'exec';
    out.command = joinArgs(test.slice(1));
  } else if (test[0] === 'CMD-SHELL') {
    out.command = text(test[1]);
  }
  return out;
}

const pairRows = (obj, skip = []) =>
  Object.entries(obj || {})
    .filter(([k]) => !skip.includes(k))
    .sort(([a], [b]) => a.localeCompare(b))
    .map(([key, value]) => ({ id: rid(), key, value: text(value) }));

export function formFromSpec(spec) {
  const s = spec || {};
  const logOptions = s.log_options || {};
  return {
    image: text(s.image),
    name: text(s.name),
    command: joinArgs(s.command),
    entrypoint: joinArgs(s.entrypoint),
    user: text(s.user),
    working_dir: text(s.working_dir),
    hostname: text(s.hostname),
    domainname: text(s.domainname),
    tty: !!s.tty,
    stdin_open: !!s.stdin_open,
    init: s.init === true ? 'true' : s.init === false ? 'false' : '',
    stop_signal: text(s.stop_signal),
    stop_timeout: s.stop_timeout == null ? '' : String(s.stop_timeout),

    env: (s.env || []).map((e) => {
      const masked = !!e.secret_masked || e.value === KEEP;
      return { id: rid(), key: text(e.key), value: masked ? '' : text(e.value), masked, wasMasked: masked };
    }),

    ports: (s.ports || []).map((p) => ({
      id: rid(), host_ip: text(p.host_ip), host_port: numText(p.host_port),
      container_port: numText(p.container_port), protocol: text(p.protocol) || 'tcp',
    })),
    expose: list(s.expose),
    publish_all_ports: !!s.publish_all_ports,

    mounts: (s.mounts || []).map((m) => ({
      id: rid(), type: text(m.type) || 'volume', source: text(m.source), target: text(m.target),
      read_only: !!m.read_only, propagation: text(m.propagation), selinux: text(m.selinux),
      no_copy: !!m.no_copy, options: text(m.options),
    })),

    network_mode: text(s.network_mode) || 'default',
    networks: (s.networks || []).map((n) => ({
      id: rid(), name: text(n.name), aliases: list(n.aliases).join(', '), ipv4: text(n.ipv4), ipv6: text(n.ipv6),
    })),
    dns: list(s.dns),
    extra_hosts: list(s.extra_hosts),

    labels: pairRows(s.labels).map((r) => ({ ...r, locked: isLockedLabel(r.key) })),
    health: healthFormFromSpec(s.healthcheck),

    restart_policy: text(s.restart_policy) || 'no',
    restart_max_retries: numText(s.restart_max_retries),
    memory: formatBytesInput(s.memory),
    memory_swap: formatSwapInput(s.memory_swap),
    cpus: formatCPUs(s.nano_cpus),
    cpu_shares: numText(s.cpu_shares),
    pids_limit: numText(s.pids_limit),

    log_driver: text(s.log_driver),
    log_max_size: text(logOptions['max-size']),
    log_max_file: text(logOptions['max-file']),
    log_options: pairRows(logOptions, ['max-size', 'max-file']),

    read_only_rootfs: !!s.read_only_rootfs,
    privileged: !!s.privileged,
    cap_add: list(s.cap_add),
    cap_drop: list(s.cap_drop),
    security_opt: list(s.security_opt),
    devices: (s.devices || []).map((d) => ({
      id: rid(), host_path: text(d.host_path), container_path: text(d.container_path), permissions: text(d.permissions) || 'rwm',
    })),
    ulimits: (s.ulimits || []).map((u) => ({ id: rid(), name: text(u.name), soft: text(u.soft), hard: text(u.hard) })),
    sysctls: pairRows(s.sysctls),
    pid_mode: text(s.pid_mode),
    ipc_mode: text(s.ipc_mode),
  };
}

// ─── form -> spec ────────────────────────────────────────────────────────────

function healthSpecFromForm(h) {
  if (h.mode === 'none') return { test: ['NONE'] };
  if (h.mode !== 'custom') return null;
  const command = h.command.trim();
  let test = [];
  if (command) test = h.kind === 'exec' ? ['CMD', ...splitArgs(command).args] : ['CMD-SHELL', command];
  return {
    test,
    interval: h.interval.trim(),
    timeout: h.timeout.trim(),
    start_period: h.start_period.trim(),
    start_interval: h.start_interval.trim(),
    retries: num(h.retries),
  };
}

const pairsToObject = (rows) => {
  const out = {};
  for (const r of rows) {
    const key = r.key.trim();
    if (key) out[key] = r.value;
  }
  return out;
};

// specFromForm builds the spec the server expects. Blank rows are ignored, and
// settings that do not apply to the chosen type or mode are left out, so
// switching a mount from "bind" to "volume" never sends a stale option.
export function specFromForm(form) {
  const f = form;
  const owns = ownsNetworkNamespace(f.network_mode);
  const logOptions = pairsToObject(f.log_options);
  if (f.log_max_size.trim()) logOptions['max-size'] = f.log_max_size.trim();
  if (f.log_max_file.trim()) logOptions['max-file'] = f.log_max_file.trim();

  return {
    image: f.image.trim(),
    name: f.name.trim(),
    command: splitArgs(f.command).args,
    entrypoint: splitArgs(f.entrypoint).args,
    env: f.env
      .filter((e) => !blank(e, ['key', 'value']) || e.masked)
      .map((e) => (e.masked
        ? { key: e.key.trim(), value: KEEP, secret_masked: true }
        : { key: e.key.trim(), value: e.value })),

    ports: f.ports
      .filter((p) => !blank(p, ['host_ip', 'host_port', 'container_port']))
      .map((p) => {
        const out = { container_port: num(p.container_port), protocol: p.protocol || 'tcp' };
        if (p.host_ip.trim()) out.host_ip = p.host_ip.trim();
        if (num(p.host_port)) out.host_port = num(p.host_port);
        return out;
      }),
    expose: [...f.expose],
    publish_all_ports: !!f.publish_all_ports,

    mounts: f.mounts
      .filter((m) => !blank(m, ['source', 'target', 'options', 'read_only', 'propagation', 'selinux', 'no_copy']))
      .map((m) => {
        const out = { type: m.type, target: m.target.trim() };
        if (m.type !== 'tmpfs' && m.source.trim()) out.source = m.source.trim();
        if (m.type !== 'tmpfs' && m.read_only) out.read_only = true;
        if (m.type === 'bind' && m.propagation) out.propagation = m.propagation;
        if (m.type !== 'tmpfs' && m.selinux) out.selinux = m.selinux;
        if (m.type === 'volume' && m.no_copy) out.no_copy = true;
        if (m.type === 'tmpfs' && m.options.trim()) out.options = m.options.trim();
        return out;
      }),

    network_mode: f.network_mode || 'default',
    networks: owns
      ? f.networks
        .filter((n) => !blank(n, ['name', 'aliases', 'ipv4', 'ipv6']))
        .map((n) => {
          const out = { name: n.name.trim() };
          const aliases = splitList(n.aliases);
          if (aliases.length) out.aliases = aliases;
          if (n.ipv4.trim()) out.ipv4 = n.ipv4.trim();
          if (n.ipv6.trim()) out.ipv6 = n.ipv6.trim();
          return out;
        })
      : [],
    dns: [...f.dns],
    extra_hosts: [...f.extra_hosts],

    labels: pairsToObject(f.labels),
    healthcheck: healthSpecFromForm(f.health),

    user: f.user.trim(),
    working_dir: f.working_dir.trim(),
    hostname: f.hostname.trim(),
    domainname: f.domainname.trim(),

    restart_policy: f.restart_policy || 'no',
    restart_max_retries: f.restart_policy === 'on-failure' ? num(f.restart_max_retries) : 0,
    memory: parseBytes(f.memory) ?? 0,
    memory_swap: parseSwap(f.memory_swap) ?? 0,
    cpu_shares: num(f.cpu_shares),
    nano_cpus: parseCPUs(f.cpus) ?? 0,
    pids_limit: num(f.pids_limit),

    log_driver: f.log_driver.trim(),
    log_options: logOptions,

    read_only_rootfs: !!f.read_only_rootfs,
    cap_add: [...f.cap_add],
    cap_drop: [...f.cap_drop],
    privileged: !!f.privileged,
    security_opt: [...f.security_opt],
    devices: f.devices
      .filter((d) => d.host_path.trim() || d.container_path.trim())
      .map((d) => ({
        host_path: d.host_path.trim(),
        container_path: d.container_path.trim() || d.host_path.trim(),
        permissions: d.permissions.trim() || 'rwm',
      })),
    ulimits: f.ulimits
      .filter((u) => !blank(u, ['soft', 'hard']))
      .map((u) => ({ name: u.name, soft: num(u.soft), hard: num(u.hard) })),
    sysctls: pairsToObject(f.sysctls),
    pid_mode: f.pid_mode,
    ipc_mode: f.ipc_mode,

    init: f.init === 'true' ? true : f.init === 'false' ? false : null,
    tty: !!f.tty,
    stdin_open: !!f.stdin_open,
    stop_signal: f.stop_signal.trim(),
    stop_timeout: f.stop_timeout.trim() === '' ? null : num(f.stop_timeout),
  };
}

// stableStringify serializes with sorted object keys, so two specs compare
// equal whatever order their labels or options were typed in.
export function stableStringify(value) {
  if (Array.isArray(value)) return `[${value.map(stableStringify).join(',')}]`;
  if (value && typeof value === 'object') {
    return `{${Object.keys(value).sort().map((k) => `${JSON.stringify(k)}:${stableStringify(value[k])}`).join(',')}}`;
  }
  return JSON.stringify(value) ?? 'null';
}

export const formKey = (form) => stableStringify(specFromForm(form));

// ─── network helpers ─────────────────────────────────────────────────────────

// networkModeOptions lists what the network mode can be set to: the special
// modes plus every attached network (the primary one is the one the container
// is created on). A mode the form cannot edit, such as container:<name>, stays
// listed so the select shows the truth.
export function networkModeOptions(form) {
  const options = [
    { value: 'default', label: 'Default (Docker bridge)' },
    { value: 'host', label: 'Host network' },
    { value: 'none', label: 'No network' },
  ];
  for (const n of form.networks) {
    const name = n.name.trim();
    if (name && name !== 'bridge' && !options.some((o) => o.value === name)) {
      options.push({ value: name, label: `Primary network: ${name}` });
    }
  }
  if (!options.some((o) => o.value === form.network_mode)) {
    options.push({ value: form.network_mode, label: form.network_mode, disabled: true });
  }
  return options;
}

// isPrimaryNetwork reports whether a row is the network the container is
// created on: it cannot be removed without changing the network mode first.
export const isPrimaryNetwork = (form, row) => row.name.trim() !== '' && row.name.trim() === form.network_mode;

// ─── importing a pasted `docker run` ─────────────────────────────────────────

// applyImportedSpec replaces the editable settings with the ones parsed from a
// `docker run` command. The container keeps its own name: renaming is a
// separate action, and a copy is made with Duplicate.
export function applyImportedSpec(current, imported) {
  const spec = { ...imported, name: current.name };
  return formFromSpec(spec);
}
