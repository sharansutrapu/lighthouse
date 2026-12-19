// The editor page's state: the loaded container, the form being edited, and the
// live plan that shows what applying the form would change. It is plain Vue
// reactivity with the API injected, so the debounce and the handling of stale
// answers can be tested without a browser.
import { reactive, computed, watch } from 'vue';
import { editorApi } from './editorApi.js';
import { formFromSpec, specFromForm, formKey, applyImportedSpec } from './editorForm.js';
import { validateForm, errorCount, introducedDangers } from './editorValidate.js';
import { planVerdict, interpretPlanError, interpretRun } from './editorChanges.js';

export const DEFAULT_OPTIONS = () => ({
  keepOld: false,
  acceptAnonymousLoss: false,
  healthTimeout: 60,
  stopTimeout: null,
  mode: 'auto',
  note: '',
});

export function useContainerEditor(containerId, { api = editorApi, debounceMs = 450 } = {}) {
  const s = reactive({
    loading: true,
    loadError: '',
    loadStatus: 0,
    info: null, // what GET /spec said about the container, apart from the spec itself
    baseline: null, // the spec as loaded
    baselineKey: '',
    form: null,
    plan: null,
    planKey: '', // the form the current plan was made for
    planning: false,
    planError: null,
    options: DEFAULT_OPTIONS(),
    force: false,
    applying: false,
  });

  let timer = null;
  let sequence = 0;
  let controller = null;
  let loadSeq = 0;
  let loadedFor = '';

  const editable = computed(() => !!s.info && s.info.editable === true);
  const draft = computed(() => (s.form ? specFromForm(s.form) : null));
  const draftKey = computed(() => (s.form ? formKey(s.form) : ''));
  const errors = computed(() => (s.form ? validateForm(s.form) : {}));
  const problemCount = computed(() => errorCount(errors.value));
  const dirty = computed(() => !!s.form && draftKey.value !== s.baselineKey);
  // The client's own view of what a non-administrator may not introduce. The
  // server enforces the same rule; this lets the page say so before asking.
  const dangers = computed(() => {
    if (!s.baseline || !draft.value || s.info?.can_edit_dangerous) return [];
    return introducedDangers(s.baseline, draft.value);
  });
  const verdict = computed(() => planVerdict(s.plan, { canForce: !!s.info?.can_force, forced: s.force }));
  const planCurrent = computed(() => !!s.plan && s.planKey === draftKey.value && !s.planning);
  const canApply = computed(
    () => editable.value && dirty.value && problemCount.value === 0 && dangers.value.length === 0
      && planCurrent.value && !s.planError && verdict.value.mode !== 'none' && !verdict.value.blocked && !s.applying,
  );

  const planOptions = () => ({
    keepOld: s.options.keepOld,
    acceptAnonymousLoss: s.options.acceptAnonymousLoss,
    healthTimeout: s.options.healthTimeout,
    stopTimeout: s.options.stopTimeout,
    mode: s.options.mode,
  });

  function cancelInFlight() {
    clearTimeout(timer);
    controller?.abort();
    sequence += 1;
  }

  function clearPlan() {
    cancelInFlight();
    s.plan = null;
    s.planKey = '';
    s.planning = false;
    s.planError = null;
  }

  async function runPlan() {
    const mine = sequence;
    const spec = draft.value;
    const key = draftKey.value;
    controller = new AbortController();
    const res = await api.planSpec(containerId(), spec, planOptions(), controller.signal);
    if (mine !== sequence) return; // a newer edit has superseded this answer
    s.planning = false;
    if (res.ok) {
      s.plan = res.data;
      s.planKey = key;
      s.planError = null;
    } else {
      s.plan = null;
      s.planKey = '';
      s.planError = interpretPlanError(res);
    }
  }

  // schedulePlan asks the server what the current form would change, after a
  // short pause so typing does not cause a request per keystroke. The previous
  // plan stays on screen meanwhile, but planCurrent is false until the new one
  // arrives, so a stale plan can never be applied.
  function schedulePlan() {
    cancelInFlight();
    if (!s.form || !editable.value || !dirty.value || problemCount.value > 0 || dangers.value.length > 0) {
      clearPlan();
      return;
    }
    s.planning = true;
    const mine = sequence;
    timer = setTimeout(() => {
      if (mine === sequence) runPlan();
    }, debounceMs);
  }

  const stopWatching = watch(
    [draftKey, () => JSON.stringify(planOptions()), () => s.baselineKey],
    schedulePlan,
  );

  async function load() {
    const mine = ++loadSeq;
    const id = containerId();
    // Reloading the container being edited (after an apply or a rename) happens
    // in the background: the form stays on screen. Another container starts clean.
    const background = !!s.form && loadedFor === id;
    if (!background) {
      cancelInFlight();
      s.form = null;
      s.info = null;
      s.baseline = null;
      s.baselineKey = '';
      s.plan = null;
      s.planKey = '';
      s.planning = false;
      s.planError = null;
      s.loading = true;
    }
    s.loadError = '';
    s.loadStatus = 0;
    const res = await api.getSpec(id);
    if (mine !== loadSeq) return false; // a newer load has taken over
    s.loading = false;
    if (!res.ok || !res.data?.spec) {
      s.loadStatus = res.status;
      s.loadError = res.error || 'The container could not be loaded.';
      return false;
    }
    const { spec, ...info } = res.data;
    clearPlan();
    loadedFor = id;
    s.info = info;
    s.baseline = spec;
    s.form = formFromSpec(spec);
    s.baselineKey = formKey(formFromSpec(spec));
    s.options = DEFAULT_OPTIONS();
    s.force = false;
    return true;
  }

  function reset() {
    if (!s.baseline) return;
    s.form = formFromSpec(s.baseline);
    s.force = false;
    s.options.acceptAnonymousLoss = false;
  }

  function importSpec(imported) {
    if (!draft.value) return;
    s.form = applyImportedSpec(draft.value, imported);
  }

  // replan re-checks the current form now, e.g. after a failed attempt.
  function replan() {
    schedulePlan();
  }

  // apply runs the change through the server and returns what happened.
  async function apply(extra = {}) {
    s.applying = true;
    try {
      const res = await api.applySpec(containerId(), draft.value, {
        ...planOptions(),
        ...extra,
        force: s.force && !!s.info?.can_force,
      });
      return interpretRun(res);
    } finally {
      s.applying = false;
    }
  }

  function stop() {
    loadSeq += 1;
    cancelInFlight();
    stopWatching();
  }

  return {
    state: s, editable, draft, draftKey, errors, problemCount, dirty, dangers, verdict, planCurrent, canApply,
    load, reset, importSpec, replan, apply, stop,
  };
}
