// Pure helpers for cron expressions and time zones, shared by the schedule and
// maintenance-window editors. The server stays the authority (it validates,
// computes the real next runs across daylight-saving changes and describes the
// expression); these helpers give instant feedback while someone types and let
// the form fall back to a sensible text when the preview request fails.

export const CRON_MAX_LENGTH = 100;

export const CRON_PRESETS = [
  { id: 'every-5-minutes', label: 'Every 5 minutes', expr: '*/5 * * * *' },
  { id: 'every-15-minutes', label: 'Every 15 minutes', expr: '*/15 * * * *' },
  { id: 'hourly', label: 'Every hour', expr: '0 * * * *' },
  { id: 'every-6-hours', label: 'Every 6 hours', expr: '0 */6 * * *' },
  { id: 'daily', label: 'Every day at 03:00', expr: '0 3 * * *' },
  { id: 'weekdays', label: 'Weekdays at 09:00', expr: '0 9 * * 1-5' },
  { id: 'weekly', label: 'Every Sunday at 02:00', expr: '0 2 * * 0' },
  { id: 'monthly', label: 'On the 1st of the month at 03:00', expr: '0 3 1 * *' },
];

export function normalizeCron(expr) {
  return String(expr ?? '').trim().replace(/\s+/g, ' ');
}

// presetFor returns the id of the preset an expression equals, or 'custom'.
export function presetFor(expr) {
  const normalized = normalizeCron(expr);
  const preset = CRON_PRESETS.find((p) => p.expr === normalized);
  return preset ? preset.id : 'custom';
}

const DESCRIPTORS = {
  '@yearly': '0 0 1 1 *',
  '@annually': '0 0 1 1 *',
  '@monthly': '0 0 1 * *',
  '@weekly': '0 0 * * 0',
  '@daily': '0 0 * * *',
  '@midnight': '0 0 * * *',
  '@hourly': '0 * * * *',
};

const MONTH_NAMES = ['jan', 'feb', 'mar', 'apr', 'may', 'jun', 'jul', 'aug', 'sep', 'oct', 'nov', 'dec'];
const DAY_NAMES = ['sun', 'mon', 'tue', 'wed', 'thu', 'fri', 'sat'];

const FIELDS = [
  { name: 'minute', min: 0, max: 59 },
  { name: 'hour', min: 0, max: 23 },
  { name: 'day of month', min: 1, max: 31 },
  { name: 'month', min: 1, max: 12, names: MONTH_NAMES, nameBase: 1 },
  { name: 'day of week', min: 0, max: 6, names: DAY_NAMES, nameBase: 0 },
];

function parseNumberOrName(text, field) {
  if (field.names) {
    const i = field.names.indexOf(text.toLowerCase());
    if (i >= 0) return i + field.nameBase;
  }
  if (!/^\d+$/.test(text)) throw new Error(`${field.name}: "${text}" is not a number`);
  return Number(text);
}

// parseField expands one cron field into its sorted values. `star` is true for
// a plain "*" (or "?"), which cron treats specially for day-of-month and day-of-week.
function parseField(text, field) {
  const values = new Set();
  let star = false;
  for (const item of text.split(',')) {
    const [range, step, extra] = item.split('/');
    if (item === '' || extra !== undefined) throw new Error(`${field.name}: "${item}" is not valid`);
    const bounds = range.split('-');
    if (bounds.length > 2) throw new Error(`${field.name}: too many hyphens in "${item}"`);
    let start;
    let end;
    let isStar = false;
    if (bounds[0] === '*' || bounds[0] === '?') {
      if (bounds.length > 1) throw new Error(`${field.name}: "${item}" is not valid`);
      start = field.min;
      end = field.max;
      isStar = true;
    } else {
      start = parseNumberOrName(bounds[0], field);
      end = bounds.length === 2 ? parseNumberOrName(bounds[1], field) : start;
    }
    let stride = 1;
    if (step !== undefined) {
      if (!/^\d+$/.test(step)) throw new Error(`${field.name}: the step "${step}" is not a number`);
      stride = Number(step);
      if (bounds.length === 1 && !isStar) end = field.max; // "5/15" means "5-max/15"
      if (stride > 1) isStar = false;
    }
    if (start < field.min) throw new Error(`${field.name}: ${start} is below the minimum (${field.min})`);
    if (end > field.max) throw new Error(`${field.name}: ${end} is above the maximum (${field.max})`);
    if (start > end) throw new Error(`${field.name}: ${start} is beyond ${end}`);
    if (stride === 0) throw new Error(`${field.name}: the step must be a positive number`);
    for (let v = start; v <= end; v += stride) values.add(v);
    star = star || isStar;
  }
  return { values: [...values].sort((a, b) => a - b), star };
}

// parseCron reads a five-field expression or shortcut. It throws an Error with
// a readable message when the expression is not valid.
export function parseCron(expr) {
  const text = normalizeCron(expr);
  if (text === '') throw new Error('Enter a cron expression.');
  if (text.length > CRON_MAX_LENGTH) throw new Error(`The expression is longer than ${CRON_MAX_LENGTH} characters.`);
  if (/^(CRON_)?TZ=/.test(text)) throw new Error('Set the time zone in the time zone field, not inside the expression.');
  if (text.toLowerCase().startsWith('@every')) throw new Error('@every is not supported; use a five-field expression.');
  let fieldsText = text;
  if (text.startsWith('@')) {
    fieldsText = DESCRIPTORS[text.toLowerCase()];
    if (!fieldsText) throw new Error(`"${text}" is not a known shortcut (use @hourly, @daily, @weekly, @monthly or @yearly).`);
  }
  const parts = fieldsText.split(' ');
  if (parts.length !== 5) {
    throw new Error(`Expected 5 fields (minute hour day-of-month month day-of-week), got ${parts.length}.`);
  }
  const [minutes, hours, doms, months, dows] = parts.map((p, i) => parseField(p, FIELDS[i]));
  return { minutes, hours, doms, months, dows };
}

// validateCronExpr is parseCron for forms: { ok, error }.
export function validateCronExpr(expr) {
  try {
    parseCron(expr);
    return { ok: true, error: '' };
  } catch (e) {
    return { ok: false, error: e.message };
  }
}

// ─── descriptions ────────────────────────────────────────────────────────────
// A port of the server's description, so the text shown while typing matches
// the text the preview endpoint returns.

const WEEKDAY_NAMES = ['Sunday', 'Monday', 'Tuesday', 'Wednesday', 'Thursday', 'Friday', 'Saturday'];
const MONTH_LONG_NAMES = ['', 'January', 'February', 'March', 'April', 'May', 'June', 'July', 'August', 'September', 'October', 'November', 'December'];

const pad2 = (n) => String(n).padStart(2, '0');

function joinNatural(items) {
  if (items.length === 0) return '';
  if (items.length === 1) return items[0];
  return `${items.slice(0, -1).join(', ')} and ${items[items.length - 1]}`;
}

// joinRuns renders sorted numbers, collapsing runs of three or more into "first through last".
function joinRuns(values, name) {
  const parts = [];
  for (let i = 0; i < values.length; ) {
    let j = i;
    while (j + 1 < values.length && values[j + 1] === values[j] + 1) j++;
    if (j - i >= 2) {
      parts.push(`${name(values[i])} through ${name(values[j])}`);
    } else {
      for (let k = i; k <= j; k++) parts.push(name(values[k]));
    }
    i = j + 1;
  }
  return joinNatural(parts);
}

// stepOf reports the step of a list that is exactly lo, lo+step, lo+2*step, ...
function stepOf(list, lo, hi) {
  if (list.length < 2 || list[0] !== lo) return null;
  const step = list[1] - list[0];
  if (step < 2) return null;
  for (let i = 0; i < list.length; i++) if (list[i] !== lo + i * step) return null;
  return list[list.length - 1] + step > hi ? step : null;
}

function describeHours(hours) {
  if (hours.length > 1 && hours[hours.length - 1] - hours[0] === hours.length - 1) {
    return `between ${pad2(hours[0])}:00 and ${pad2(hours[hours.length - 1])}:59`;
  }
  if (hours.length === 1) return `during hour ${hours[0]}`;
  return `during hours ${joinNatural(hours.map(String))}`;
}

function describeTime(minutes, hours) {
  const allMinutes = minutes.length === 60;
  const allHours = hours.length === 24;
  if (allMinutes && allHours) return 'Every minute';
  if (allHours) {
    const step = stepOf(minutes, 0, 59);
    if (step) return `Every ${step} minutes`;
    if (minutes.length === 1) return minutes[0] === 0 ? 'Every hour, on the hour' : `Every hour at minute ${minutes[0]}`;
    return `Every hour at minutes ${joinNatural(minutes.map(String))}`;
  }
  if (allMinutes) return `Every minute ${describeHours(hours)}`;
  if (minutes.length * hours.length <= 8) {
    const times = [];
    for (const h of hours) for (const m of minutes) times.push(`${pad2(h)}:${pad2(m)}`);
    return `At ${joinNatural(times)}`;
  }
  const minuteStep = stepOf(minutes, 0, 59);
  if (minuteStep) return `Every ${minuteStep} minutes ${describeHours(hours)}`;
  if (minutes.length === 1) {
    const hourStep = stepOf(hours, 0, 23);
    if (hourStep) {
      return minutes[0] === 0 ? `Every ${hourStep} hours, on the hour` : `Every ${hourStep} hours at minute ${minutes[0]}`;
    }
    return `At minute ${minutes[0]} ${describeHours(hours)}`;
  }
  return `At minutes ${joinNatural(minutes.map(String))} ${describeHours(hours)}`;
}

function describeWeekdays(dows) {
  // Monday-first so that weekdays form one run and Sunday closes the week.
  const order = dows.map((d) => (d + 6) % 7).sort((a, b) => a - b);
  return joinRuns(order, (i) => WEEKDAY_NAMES[(i + 1) % 7]);
}

function describeMonthDays(doms) {
  if (doms.length === 1) return `day ${doms[0]} of the month`;
  return `days ${joinRuns(doms, String)} of the month`;
}

// describeCron explains an expression in plain English ("At 02:30 on Monday
// through Friday"). It returns '' for an invalid expression.
export function describeCron(expr) {
  let parsed;
  try {
    parsed = parseCron(expr);
  } catch {
    return '';
  }
  const { minutes, hours, doms, months, dows } = parsed;
  const when = describeTime(minutes.values, hours.values);
  let days = '';
  if (doms.star && (dows.star || dows.values.length === 7)) {
    if (when.startsWith('At ')) days = 'every day';
  } else if (doms.star) {
    days = `on ${describeWeekdays(dows.values)}`;
  } else if (dows.star) {
    days = `on ${describeMonthDays(doms.values)}`;
  } else {
    days = `on ${describeMonthDays(doms.values)} and on ${describeWeekdays(dows.values)}`;
  }
  const inMonths = months.values.length < 12 ? `in ${joinRuns(months.values, (i) => MONTH_LONG_NAMES[i])}` : '';
  return [when, days, inMonths].filter(Boolean).join(' ');
}

// ─── time zones ──────────────────────────────────────────────────────────────

const TZ_NAME = /^[A-Za-z0-9_+-]+(\/[A-Za-z0-9_+-]+){0,2}$/;

// isValidTimezoneName applies the same shape check as the server: an IANA
// name, never "Local", never a path.
export function isValidTimezoneName(name) {
  const text = String(name ?? '').trim();
  return text.length > 0 && text.length <= 64 && TZ_NAME.test(text) && text.toLowerCase() !== 'local';
}

export function browserTimezone() {
  try {
    return Intl.DateTimeFormat().resolvedOptions().timeZone || 'UTC';
  } catch {
    return 'UTC';
  }
}

// timezoneOptions lists zones for a picker: UTC, the browser's zone, then every
// zone the runtime knows.
export function timezoneOptions(browserZone = browserTimezone()) {
  let all = [];
  try {
    all = Intl.supportedValuesOf('timeZone');
  } catch {
    all = [];
  }
  const out = ['UTC'];
  if (browserZone && browserZone !== 'UTC') out.push(browserZone);
  for (const zone of all) if (!out.includes(zone)) out.push(zone);
  return out;
}

// formatRunTime renders an instant for a person, in the given zone
// ("Mon 3 Jun, 03:00 CEST"); an unknown zone falls back to UTC.
export function formatRunTime(iso, timezone = 'UTC') {
  const t = Date.parse(iso);
  if (Number.isNaN(t)) return '';
  const options = { weekday: 'short', day: 'numeric', month: 'short', hour: '2-digit', minute: '2-digit', hourCycle: 'h23', timeZoneName: 'short' };
  try {
    return new Intl.DateTimeFormat('en-GB', { ...options, timeZone: timezone }).format(t);
  } catch {
    return new Intl.DateTimeFormat('en-GB', { ...options, timeZone: 'UTC' }).format(t);
  }
}

// timeUntil renders an instant as "in 5m", "in 3h" or "in 2d"; "now" when it
// is due and "overdue" when it has passed.
export function timeUntil(iso, now = Date.now()) {
  const t = Date.parse(iso);
  if (Number.isNaN(t)) return '';
  const seconds = Math.round((t - now) / 1000);
  if (seconds < -45) return 'overdue';
  if (seconds <= 45) return 'now';
  const minutes = Math.round(seconds / 60);
  if (minutes < 60) return `in ${minutes}m`;
  const hours = Math.round(minutes / 60);
  if (hours < 48) return `in ${hours}h`;
  return `in ${Math.round(hours / 24)}d`;
}
