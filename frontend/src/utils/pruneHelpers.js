// pruneReclaimedBytes extracts the freed space from a prune response. The
// Docker result is wrapped differently depending on where the prune ran: the
// local handler answers {Report: {Report: {SpaceReclaimed}}}, a spoke
// {Report: {SpaceReclaimed}} and older payloads a bare {SpaceReclaimed}.
export function pruneReclaimedBytes(data) {
  let node = data;
  for (let depth = 0; depth < 4 && node && typeof node === 'object'; depth++) {
    const value = Number(node.SpaceReclaimed);
    if (Number.isFinite(value) && value >= 0 && 'SpaceReclaimed' in node) return value;
    node = node.Report;
  }
  return 0;
}
