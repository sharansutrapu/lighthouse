export function formatRateBytesPerSec(bytesPerSec) {
  const n = Number(bytesPerSec);
  if (!Number.isFinite(n) || n <= 0) return '0 B/s';
  const units = ['B/s', 'KB/s', 'MB/s', 'GB/s'];
  let idx = 0;
  let val = n;
  while (val >= 1024 && idx < units.length - 1) {
    val /= 1024;
    idx += 1;
  }
  return `${val >= 100 ? val.toFixed(0) : val.toFixed(2)} ${units[idx]}`;
}

export function formatUptimePct(pct) {
  const n = Number(pct);
  if (!Number.isFinite(n) || n < 0) return '—';
  return `${n.toFixed(n >= 99.95 ? 2 : 1)}%`;
}

export function uptimeBadgeClass(pct) {
  const n = Number(pct);
  if (!Number.isFinite(n) || n < 0) return 'badge-muted';
  if (n >= 99.5) return 'badge-success';
  if (n >= 95.0) return 'badge-warn';
  return 'badge-danger';
}

export function formatForecastLabel(forecast) {
  if (!forecast || !forecast.available) {
    return forecast?.reason || 'Insufficient disk history for forecast';
  }
  const days = Number(forecast.days_until_full);
  if (!Number.isFinite(days) || days < 0) return 'Disk usage flat or shrinking';
  if (days < 7) return `Critical: disk full in ~${Math.max(1, Math.round(days))}d`;
  return `Estimated full in ~${Math.round(days)}d`;
}

export function formatMemoryMB(bytes) {
  const n = Number(bytes);
  if (!Number.isFinite(n) || n <= 0) return '0 MB';
  const mb = n / (1024 * 1024);
  if (mb >= 1024) return `${(mb / 1024).toFixed(2)} GB`;
  return `${Math.round(mb)} MB`;
}
