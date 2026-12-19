// splitImageRef splits an image reference into a display name and tag.
// A colon only separates the tag when it comes after the last "/", so a
// registry port ("registry:5000/team/app") is not mistaken for a tag, and a
// digest reference ("app@sha256:abc...") keeps its digest as the tag.
export function splitImageRef(image) {
  const ref = String(image ?? '');
  if (!ref) return { name: '', tag: 'latest' };
  const at = ref.indexOf('@');
  if (at >= 0) return { name: ref.slice(0, at), tag: ref.slice(at + 1) };
  const slash = ref.lastIndexOf('/');
  const colon = ref.lastIndexOf(':');
  if (colon > slash) return { name: ref.slice(0, colon), tag: ref.slice(colon + 1) || 'latest' };
  return { name: ref, tag: 'latest' };
}
