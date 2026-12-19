// Pure helpers for <input type="datetime-local"> based time windows. Inputs
// hold the user's local wall-clock time; the API expects an absolute instant,
// so local values are converted to ISO-8601 (UTC) before they are sent.

const pad = (n) => String(n).padStart(2, '0');

// toDateTimeLocal formats a Date as "YYYY-MM-DDTHH:mm" in local time.
export function toDateTimeLocal(date) {
  return `${date.getFullYear()}-${pad(date.getMonth() + 1)}-${pad(date.getDate())}T${pad(date.getHours())}:${pad(date.getMinutes())}`;
}

// presetRange returns the { from, to } window (datetime-local strings) for a
// named preset, or null for an unknown preset.
export function presetRange(type, now = new Date()) {
  const startOfDay = (d) => new Date(d.getFullYear(), d.getMonth(), d.getDate(), 0, 0, 0, 0);
  const daysAgo = (d, n) => new Date(d.getFullYear(), d.getMonth(), d.getDate() - n, d.getHours(), d.getMinutes());
  switch (type) {
    case 'today':
      return { from: toDateTimeLocal(startOfDay(now)), to: toDateTimeLocal(now) };
    case 'yesterday': {
      const start = startOfDay(daysAgo(now, 1));
      const end = new Date(start.getFullYear(), start.getMonth(), start.getDate(), 23, 59);
      return { from: toDateTimeLocal(start), to: toDateTimeLocal(end) };
    }
    case '7d':
      return { from: toDateTimeLocal(daysAgo(now, 7)), to: toDateTimeLocal(now) };
    case '30d':
      return { from: toDateTimeLocal(daysAgo(now, 30)), to: toDateTimeLocal(now) };
    default:
      return null;
  }
}

// localInputToISO converts a datetime-local value to an ISO-8601 instant.
// With endOfMinute the instant is the last millisecond of that minute, so an
// upper bound of "10:30" still includes events stamped 10:30:42.
export function localInputToISO(value, endOfMinute = false) {
  if (!value) return '';
  const d = new Date(value);
  if (Number.isNaN(d.getTime())) return '';
  if (endOfMinute) d.setSeconds(59, 999);
  return d.toISOString();
}

// validateRange checks a { from, to } window and returns a message, or "" when it is usable.
export function validateRange(from, to) {
  if (!from && !to) return '';
  if (!from || !to) return 'Choose both a start and an end, or clear both.';
  const start = new Date(from);
  const end = new Date(to);
  if (Number.isNaN(start.getTime()) || Number.isNaN(end.getTime())) return 'Enter valid dates.';
  if (start > end) return 'The start must be before the end.';
  return '';
}
