import { apiFetch, getAPIError } from '../../utils/apiFetch.js';

// downloadFromApi fetches an authenticated API path and hands the response to
// the browser as a file. A plain link cannot do this because the API needs the
// session token in a header.
export async function downloadFromApi(path, filename) {
  const res = await apiFetch(path);
  if (!res.ok) throw new Error(await getAPIError(res, 'The download failed.'));
  const blob = await res.blob();
  const url = URL.createObjectURL(blob);
  const link = document.createElement('a');
  link.href = url;
  link.download = filename;
  document.body.appendChild(link);
  link.click();
  document.body.removeChild(link);
  setTimeout(() => URL.revokeObjectURL(url), 10000);
}
