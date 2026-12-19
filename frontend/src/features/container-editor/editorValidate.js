// Client-side checks that give feedback while typing. They mirror the rules the
// server enforces (the server stays the authority and re-validates everything),
// and they include the "dangerous setting" rule, so a user who may not introduce
// a risky setting hears about it before the request is made.
import { splitArgs, parseBytes, parseSwap, parseCPUs, parseDuration, parseIntField, isIP, isIPv4, isIPv6 } from './editorUnits.js';
import { splitList, ownsNetworkNamespace } from './editorForm.js';

export const CONTAINER_NAME_RE = /^[a-zA-Z0-9][a-zA-Z0-9_.-]+$/;
const VOLUME_NAME_RE = /^[a-zA-Z0-9][a-zA-Z0-9_.-]*$/;
const ALIAS_RE = /^[a-zA-Z0-9]([a-zA-Z0-9_.-]{0,61}[a-zA-Z0-9])?$/;
const HOSTNAME_RE = /^[a-zA-Z0-9]([a-zA-Z0-9.-]{0,251}[a-zA-Z0-9])?$/;
const USER_RE = /^[a-zA-Z0-9_][a-zA-Z0-9_.$-]*(:[a-zA-Z0-9_][a-zA-Z0-9_.$-]*)?$/;
const LOG_DRIVER_RE = /^[a-z][a-z0-9-]{0,63}$/;
const SYSCTL_RE = /^[a-z0-9][a-z0-9._-]{0,127}$/;
const TMPFS_OPTIONS_RE = /^[a-zA-Z0-9=,_.:-]{0,512}$/;
const STOP_SIGNAL_RE = /^(SIG)?[A-Z0-9+]{1,16}$/;
const CAP_RE = /^[A-Z][A-Z0-9_]{0,63}$/;

export const RESTART_POLICIES = ['no', 'always', 'unless-stopped', 'on-failure'];
export const ULIMIT_NAMES = ['core', 'cpu', 'data', 'fsize', 'locks', 'memlock', 'msgqueue', 'nice', 'nofile', 'nproc', 'rss', 'rtprio', 'rttime', 'sigpending', 'stack'];
export const IPC_MODES = ['', 'none', 'private', 'shareable', 'host'];
export const BIND_PROPAGATIONS = ['shared', 'slave', 'private', 'rshared', 'rslave', 'rprivate'];

// validateContainerName returns a message, or '' when the name is acceptable.
export function validateContainerName(name) {
  const n = String(name ?? '').trim();
  if (!n) return 'A name is required.';
  if (n.length > 128) return 'The name can be at most 128 characters.';
  if (!CONTAINER_NAME_RE.test(n)) return 'Use letters, digits, "_", "." and "-", starting with a letter or digit (at least 2 characters).';
  return '';
}

const isPath = (p) => p.startsWith('/') && p.length <= 4096 && !/[\0\r\n:]/.test(p);
const validPort = (n) => Number.isInteger(n) && n >= 1 && n <= 65535;

// normalizeCap turns "cap_net_admin" and "net_admin" into "NET_ADMIN".
export function normalizeCap(value) {
  return String(value ?? '').trim().toUpperCase().replace(/^CAP_/, '');
}

// validateForm checks a form model and returns { path: message }. A path names
// the field ("name", "ports.1.container_port", "env.0.key"); an empty object
// means the form is valid.
export function validateForm(form) {
  const errors = {};
  const fail = (path, message) => {
    if (!(path in errors)) errors[path] = message;
  };
  const f = form;

  if (!f.image.trim()) fail('image', 'An image is required.');
  else if (/\s/.test(f.image.trim()) || f.image.trim().length > 512) fail('image', 'That is not a valid image reference.');

  const nameError = validateContainerName(f.name);
  if (nameError) fail('name', nameError);

  for (const field of ['command', 'entrypoint']) {
    const { error } = splitArgs(f[field]);
    if (error) fail(field, error);
  }
  if (f.user.trim() && (f.user.trim().length > 128 || !USER_RE.test(f.user.trim()))) fail('user', 'Use a user or uid, optionally followed by :group.');
  if (f.working_dir.trim() && !isPath(f.working_dir.trim())) fail('working_dir', 'Use an absolute path.');
  if (f.hostname.trim() && !HOSTNAME_RE.test(f.hostname.trim())) fail('hostname', 'That is not a valid host name.');
  if (f.domainname.trim() && !HOSTNAME_RE.test(f.domainname.trim())) fail('domainname', 'That is not a valid domain name.');
  if (f.stop_signal.trim() && !STOP_SIGNAL_RE.test(f.stop_signal.trim())) fail('stop_signal', 'Use a signal name such as SIGTERM.');
  if (f.stop_timeout.trim()) {
    const n = parseIntField(f.stop_timeout);
    if (!Number.isInteger(n) || n < 0 || n > 3600) fail('stop_timeout', 'Use 0 to 3600 seconds.');
  }

  validateEnv(f, fail);
  validatePorts(f, fail);
  validateMounts(f, fail);
  validateNetworks(f, fail);
  validateLabels(f, fail);
  validateHealth(f, fail);
  validateResources(f, fail);
  validateLogging(f, fail);
  validateSecurity(f, fail);
  return errors;
}

export const errorCount = (errors) => Object.keys(errors).length;

function visibleRows(rows, keys) {
  return rows
    .map((row, index) => ({ row, index }))
    .filter(({ row }) => !keys.every((k) => row[k] === '' || row[k] === false || row[k] == null));
}

function validateEnv(f, fail) {
  const seen = new Set();
  f.env.forEach((e, i) => {
    if (e.masked) {
      seen.add(e.key);
      return;
    }
    if (e.key === '' && e.value === '') return;
    const key = e.key.trim();
    if (!key) fail(`env.${i}.key`, 'A variable needs a name.');
    else if (key.length > 256 || /[=\s\0]/.test(key)) fail(`env.${i}.key`, 'A name cannot contain spaces or "=".');
    else if (seen.has(key)) fail(`env.${i}.key`, `${key} is defined twice.`);
    seen.add(key);
  });
}

function validatePorts(f, fail) {
  const seen = new Set();
  for (const { row: p, index: i } of visibleRows(f.ports, ['host_ip', 'host_port', 'container_port'])) {
    const container = parseIntField(p.container_port);
    const host = parseIntField(p.host_port);
    if (!validPort(container)) fail(`ports.${i}.container_port`, 'Use a container port from 1 to 65535.');
    if (!Number.isInteger(host) || host < 0 || host > 65535) fail(`ports.${i}.host_port`, 'Use a host port from 1 to 65535, or leave it empty for a random one.');
    if (p.host_ip.trim() && !isIP(p.host_ip.trim())) fail(`ports.${i}.host_ip`, 'That is not a valid IP address.');
    if (!['tcp', 'udp', 'sctp'].includes(p.protocol)) fail(`ports.${i}.protocol`, 'Use tcp, udp or sctp.');
    if (Number.isInteger(host) && host > 0) {
      const key = `${p.host_ip.trim()}|${host}|${p.protocol}`;
      if (seen.has(key)) fail(`ports.${i}.host_port`, `${host}/${p.protocol} is published twice.`);
      seen.add(key);
    }
  }
  f.expose.forEach((e, i) => {
    const m = /^(\d{1,5})(?:\/(tcp|udp|sctp))?$/.exec(e);
    if (!m || !validPort(Number(m[1]))) fail(`expose.${i}`, `"${e}" must look like 8080 or 53/udp.`);
  });
}

function validateMounts(f, fail) {
  const targets = new Set();
  for (const { row: m, index: i } of visibleRows(f.mounts, ['source', 'target', 'options', 'read_only', 'propagation', 'selinux', 'no_copy'])) {
    const target = m.target.trim();
    if (!isPath(target) || target === '/') fail(`mounts.${i}.target`, 'Use an absolute path inside the container, without ":".');
    else if (targets.has(target)) fail(`mounts.${i}.target`, `${target} is mounted twice.`);
    targets.add(target);
    const source = m.source.trim();
    if (m.type === 'bind' && !isPath(source)) fail(`mounts.${i}.source`, 'Use an absolute path on the Docker host, without ":".');
    if (m.type === 'volume' && source && (source.length > 255 || !VOLUME_NAME_RE.test(source))) fail(`mounts.${i}.source`, 'Use a volume name, or leave it empty for an anonymous volume.');
    if (m.type === 'tmpfs' && !TMPFS_OPTIONS_RE.test(m.options.trim())) fail(`mounts.${i}.options`, 'Options may contain letters, digits and = , _ . : -');
  }
}

function validateNetworks(f, fail) {
  if (ownsNetworkNamespace(f.network_mode)) validateNetworkRows(f, fail);
  f.dns.forEach((d, i) => {
    if (!isIP(d)) fail(`dns.${i}`, `"${d}" is not a valid IP address.`);
  });
  f.extra_hosts.forEach((h, i) => {
    const [host, ...rest] = h.split(':');
    const ip = rest.join(':').replace(/^\[|\]$/g, '');
    if (!HOSTNAME_RE.test(host) || !(isIP(ip) || ip === 'host-gateway')) fail(`extra_hosts.${i}`, `"${h}" must look like name:ip.`);
  });
}

function validateNetworkRows(f, fail) {
  const seen = new Set();
  for (const { row: n, index: i } of visibleRows(f.networks, ['name', 'aliases', 'ipv4', 'ipv6'])) {
    const name = n.name.trim();
    if (!name || name.length > 128 || !VOLUME_NAME_RE.test(name)) fail(`networks.${i}.name`, 'Use a network name.');
    else if (seen.has(name)) fail(`networks.${i}.name`, `${name} is attached twice.`);
    seen.add(name);
    for (const alias of splitList(n.aliases)) {
      if (!ALIAS_RE.test(alias)) fail(`networks.${i}.aliases`, `"${alias}" is not a valid DNS alias.`);
    }
    if (n.ipv4.trim() && !isIPv4(n.ipv4.trim())) fail(`networks.${i}.ipv4`, 'That is not a valid IPv4 address.');
    if (n.ipv6.trim() && !isIPv6(n.ipv6.trim())) fail(`networks.${i}.ipv6`, 'That is not a valid IPv6 address.');
    if (name === 'bridge' && (splitList(n.aliases).length || n.ipv4.trim() || n.ipv6.trim())) {
      fail(`networks.${i}.name`, 'Aliases and fixed addresses need a user-defined network, not the default bridge.');
    }
  }
}

function validateLabels(f, fail) {
  const seen = new Set();
  f.labels.forEach((l, i) => {
    if (l.key === '' && l.value === '') return;
    const key = l.key.trim();
    if (!key) fail(`labels.${i}.key`, 'A label needs a name.');
    else if (key.length > 256 || /[\r\n\0]/.test(key)) fail(`labels.${i}.key`, 'That label name is not valid.');
    else if (seen.has(key)) fail(`labels.${i}.key`, `${key} is defined twice.`);
    seen.add(key);
  });
}

function validateDuration(value, path, fail) {
  const ms = parseDuration(value);
  if (ms === null || (ms !== 0 && ms < 1) || ms > 24 * 3600 * 1000) fail(path, 'Use a duration such as 30s or 1m30s (1 ms to 24 h).');
}

function validateHealth(f, fail) {
  const h = f.health;
  if (h.mode !== 'custom') return;
  const { error } = h.kind === 'exec' ? splitArgs(h.command) : { error: '' };
  if (error) fail('health.command', error);
  for (const field of ['interval', 'timeout', 'start_period', 'start_interval']) validateDuration(h[field], `health.${field}`, fail);
  const retries = parseIntField(h.retries);
  if (!Number.isInteger(retries) || retries < 0 || retries > 1000) fail('health.retries', 'Use 0 to 1000.');
}

function validateResources(f, fail) {
  if (!RESTART_POLICIES.includes(f.restart_policy)) fail('restart_policy', 'Choose a restart policy.');
  if (f.restart_policy === 'on-failure') {
    const n = parseIntField(f.restart_max_retries);
    if (!Number.isInteger(n) || n < 0 || n > 1000000) fail('restart_max_retries', 'Use 0 (no limit) to 1000000.');
  }
  const memory = parseBytes(f.memory);
  if (memory === null) fail('memory', 'Use a size such as 512m or 2g.');
  else if (memory !== 0 && memory < 6 * 1024 * 1024) fail('memory', 'The memory limit must be at least 6 MiB.');
  const swap = parseSwap(f.memory_swap);
  if (swap === null) fail('memory_swap', 'Use a size such as 1g, -1 for unlimited, or leave it empty.');
  else if (swap > 0 && !memory) fail('memory_swap', 'Set a memory limit first.');
  else if (swap > 0 && memory && swap < memory) fail('memory_swap', 'Memory + swap cannot be smaller than the memory limit.');
  const cpus = parseCPUs(f.cpus);
  if (cpus === null || cpus > 1024e9) fail('cpus', 'Use a number of CPUs such as 0.5 or 2.');
  const shares = parseIntField(f.cpu_shares);
  if (!Number.isInteger(shares) || shares < 0 || shares === 1 || shares > 262144) fail('cpu_shares', 'Use 0 or a value from 2 to 262144.');
  if (!Number.isInteger(parseIntField(f.pids_limit))) fail('pids_limit', 'Use a whole number.');
}

function validateLogging(f, fail) {
  if (f.log_driver.trim() && !LOG_DRIVER_RE.test(f.log_driver.trim())) fail('log_driver', 'That is not a valid logging driver name.');
  if (f.log_max_size.trim() && !/^\d+[kKmMgG]?$/.test(f.log_max_size.trim())) fail('log_max_size', 'Use a size such as 10m.');
  if (f.log_max_file.trim() && !(/^\d{1,6}$/.test(f.log_max_file.trim()) && f.log_max_file.trim() !== '0')) fail('log_max_file', 'Use a positive number.');
  const seen = new Set();
  f.log_options.forEach((o, i) => {
    if (o.key === '' && o.value === '') return;
    const key = o.key.trim();
    if (!key) fail(`log_options.${i}.key`, 'An option needs a name.');
    else if (seen.has(key) || key === 'max-size' || key === 'max-file') fail(`log_options.${i}.key`, `${key} is defined twice.`);
    seen.add(key);
  });
}

function validateSecurity(f, fail) {
  for (const field of ['cap_add', 'cap_drop']) {
    f[field].forEach((c, i) => {
      if (c !== 'ALL' && !CAP_RE.test(c)) fail(`${field}.${i}`, `"${c}" is not a capability name.`);
    });
  }
  f.devices.forEach((d, i) => {
    if (!d.host_path.trim() && !d.container_path.trim()) return;
    if (!isPath(d.host_path.trim()) || !isPath((d.container_path.trim() || d.host_path.trim()))) fail(`devices.${i}.host_path`, 'Use absolute paths without ":".');
    if (!/^[rwm]{1,3}$/.test(d.permissions.trim() || 'rwm')) fail(`devices.${i}.permissions`, 'Use a combination of r, w and m.');
  });
  const seen = new Set();
  for (const { row: u, index: i } of visibleRows(f.ulimits, ['soft', 'hard'])) {
    const soft = parseIntField(u.soft);
    const hard = parseIntField(u.hard);
    if (!ULIMIT_NAMES.includes(u.name)) fail(`ulimits.${i}.name`, 'Choose a limit.');
    else if (seen.has(u.name)) fail(`ulimits.${i}.name`, `${u.name} is set twice.`);
    seen.add(u.name);
    if (!Number.isInteger(soft) || !Number.isInteger(hard) || soft < -1 || hard < -1 || (hard !== -1 && soft > hard) || (soft === -1 && hard !== -1)) {
      fail(`ulimits.${i}.soft`, 'Use whole numbers (-1 is unlimited); the soft limit cannot exceed the hard limit.');
    }
  }
  const keys = new Set();
  f.sysctls.forEach((s, i) => {
    if (s.key === '' && s.value === '') return;
    const key = s.key.trim();
    if (!SYSCTL_RE.test(key)) fail(`sysctls.${i}.key`, 'That is not a valid sysctl name.');
    else if (keys.has(key)) fail(`sysctls.${i}.key`, `${key} is defined twice.`);
    keys.add(key);
  });
  if (f.pid_mode !== '' && f.pid_mode !== 'host' && !/^container:[a-zA-Z0-9][a-zA-Z0-9_.-]+$/.test(f.pid_mode)) fail('pid_mode', 'Use the default, host or container:<name>.');
  if (!IPC_MODES.includes(f.ipc_mode) && !/^container:[a-zA-Z0-9][a-zA-Z0-9_.-]+$/.test(f.ipc_mode)) fail('ipc_mode', 'Choose an IPC mode.');
}

// ─── dangerous settings ──────────────────────────────────────────────────────

// Capabilities Docker grants without being asked.
export const DEFAULT_CAPS = [
  'CHOWN', 'DAC_OVERRIDE', 'FSETID', 'FOWNER', 'MKNOD', 'NET_RAW', 'SETGID', 'SETUID', 'SETFCAP',
  'SETPCAP', 'NET_BIND_SERVICE', 'SYS_CHROOT', 'KILL', 'AUDIT_WRITE',
];

export function cleanPath(p) {
  const out = [];
  for (const part of String(p).split('/')) {
    if (part === '' || part === '.') continue;
    if (part === '..') out.pop();
    else out.push(part);
  }
  return `/${out.join('/')}`;
}

// sensitiveBindReason explains why mounting a host path is dangerous, or ''.
export function sensitiveBindReason(source) {
  const p = cleanPath(source);
  if (p === '/') return 'it exposes the whole host filesystem';
  if (p.endsWith('/docker.sock') || p === '/var/run' || p === '/run' || p === '/var') {
    return 'it exposes the Docker socket, which gives full control of the host';
  }
  return '';
}

// dangerousSettings lists the settings of a spec that widen what the container
// can do to the host. Only an administrator may introduce or change one.
export function dangerousSettings(spec) {
  const out = [];
  const s = spec || {};
  if (s.privileged) out.push({ key: 'privileged', path: 'privileged', reason: 'privileged mode gives the container almost unrestricted access to the host' });
  for (const c of s.cap_add || []) {
    if (!DEFAULT_CAPS.includes(c)) out.push({ key: `cap_add:${c}`, path: `cap_add.${c}`, reason: `the capability ${c} goes beyond Docker's default set` });
  }
  for (const [field, mode] of [['network_mode', s.network_mode], ['pid_mode', s.pid_mode], ['ipc_mode', s.ipc_mode]]) {
    if (mode === 'host') out.push({ key: `${field}:host`, path: field, reason: `${field}=host shares the host's namespace with the container` });
  }
  for (const m of s.mounts || []) {
    const why = m.type === 'bind' ? sensitiveBindReason(m.source || '') : '';
    if (why) out.push({ key: `mount:${m.source}:${m.target}`, path: `mounts.${m.target}`, reason: `mounting ${m.source} is dangerous: ${why}` });
  }
  for (const d of s.devices || []) {
    out.push({
      key: `device:${d.host_path}:${d.container_path}:${d.permissions}`, path: `devices.${d.container_path}`,
      reason: `the host device ${d.host_path} becomes accessible to the container`,
    });
  }
  for (const o of s.security_opt || []) {
    const lower = o.toLowerCase();
    if (lower.includes('unconfined') || lower === 'label=disable' || lower === 'label:disable') {
      out.push({ key: `security_opt:${o}`, path: `security_opt.${o}`, reason: `the security option ${o} turns off a protection` });
    }
  }
  return out.sort((a, b) => (a.key < b.key ? -1 : a.key > b.key ? 1 : 0));
}

// introducedDangers returns the dangerous settings that `next` has and `base`
// does not.
export function introducedDangers(base, next) {
  const have = new Set(dangerousSettings(base).map((d) => d.key));
  return dangerousSettings(next).filter((d) => !have.has(d.key));
}

// capNeedsAdmin reports whether adding this capability is a dangerous change.
export const capNeedsAdmin = (cap) => !DEFAULT_CAPS.includes(normalizeCap(cap));

// securityOptNeedsAdmin reports whether a security option turns a protection off.
export function securityOptNeedsAdmin(option) {
  const lower = String(option).toLowerCase();
  return lower.includes('unconfined') || lower === 'label=disable' || lower === 'label:disable';
}
