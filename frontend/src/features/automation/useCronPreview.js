import { computed, onBeforeUnmount, reactive, watch } from 'vue';
import { api } from '../_shared/api.js';
import { describeCron, validateCronExpr } from './cron.js';

// useCronPreview keeps the next runs and the plain-English description of a
// cron expression up to date while someone types. The browser checks the
// expression at once; the server (which knows about daylight-saving changes)
// is asked, after a short pause, for the real next runs.
export function useCronPreview(getExpr, getZone, { count = 5, delay = 350 } = {}) {
  const preview = reactive({ loading: false, error: '', description: '', next: [] });
  let timer = null;
  let sequence = 0;

  const cronCheck = computed(() => validateCronExpr(getExpr()));
  const description = computed(() => preview.description || describeCron(getExpr()));

  async function refresh() {
    const mine = ++sequence;
    const expr = String(getExpr() ?? '').trim();
    const zone = String(getZone() ?? '').trim();
    if (!validateCronExpr(expr).ok || !zone) {
      preview.loading = false;
      preview.error = '';
      preview.description = '';
      preview.next = [];
      return;
    }
    preview.loading = true;
    const query = new URLSearchParams({ cron: expr, tz: zone, count: String(count) });
    const res = await api(`/api/schedules/preview?${query}`);
    if (mine !== sequence) return; // a newer request is on its way
    preview.loading = false;
    if (res.ok) {
      preview.error = '';
      preview.description = res.data?.description || '';
      preview.next = res.data?.next || [];
    } else {
      preview.error = res.error;
      preview.description = '';
      preview.next = [];
    }
  }

  watch(
    () => [getExpr(), getZone()],
    () => {
      // Whatever is on screen describes the previous input: drop it at once and
      // ignore any request still in flight for it.
      sequence += 1;
      preview.error = '';
      preview.description = '';
      preview.next = [];
      preview.loading = validateCronExpr(String(getExpr() ?? '').trim()).ok && String(getZone() ?? '').trim() !== '';
      clearTimeout(timer);
      timer = setTimeout(refresh, delay);
    },
    { immediate: true },
  );
  onBeforeUnmount(() => {
    clearTimeout(timer);
    sequence += 1;
  });

  return { preview, cronCheck, description };
}
