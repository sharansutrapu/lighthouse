// summarizePullStream turns the raw Docker pull stream (one JSON object per
// line) returned by POST /api/images/pull into readable text. Docker reports
// pull failures inside the stream while still answering HTTP 200, so the
// result carries an `error` the caller must treat as a failed pull.
export function summarizePullStream(details) {
  const lines = String(details ?? '').split(/\r?\n/).map((line) => line.trim()).filter(Boolean);
  const out = [];
  let error = '';
  for (const line of lines) {
    let msg;
    try {
      msg = JSON.parse(line);
    } catch {
      out.push(line);
      continue;
    }
    if (!msg || typeof msg !== 'object') continue;
    const failure = msg.error || msg.errorDetail?.message;
    if (failure) {
      error = String(failure);
      continue;
    }
    if (typeof msg.status !== 'string' || !msg.status) continue;
    // Per-layer progress ticks are noise; keep digest/status summary lines only.
    if (msg.id && /^(Waiting|Pulling fs layer|Downloading|Extracting|Verifying Checksum|Download complete|Pull complete)$/.test(msg.status)) continue;
    const text = msg.id ? `${msg.status}: ${msg.id}` : msg.status;
    if (out[out.length - 1] !== text) out.push(text);
  }
  return { text: out.join('\n'), error };
}
