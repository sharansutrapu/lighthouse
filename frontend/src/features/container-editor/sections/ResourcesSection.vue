<template>
  <section id="section-resources" class="ce-card" aria-labelledby="h-resources">
    <h2 id="h-resources">Resources</h2>
    <p class="ce-card-sub">
      Limits and the restart policy. When only these change, and a limit is not being removed, they are applied to the running container
      without a restart.
    </p>
    <div class="ce-grid">
      <Field label="Restart policy" :error="ed.errors.restart_policy" v-slot="{ id }">
        <select :id="id" v-model="ed.form.restart_policy" class="ce-input">
          <option value="no">Never</option>
          <option value="always">Always</option>
          <option value="unless-stopped">Unless stopped</option>
          <option value="on-failure">On failure</option>
        </select>
      </Field>
      <Field v-if="ed.form.restart_policy === 'on-failure'" label="Maximum retries" :error="ed.errors.restart_max_retries" hint="0 keeps retrying forever." v-slot="{ id, describedby, invalid }">
        <input :id="id" v-model="ed.form.restart_max_retries" class="ce-input" type="text" inputmode="numeric" placeholder="0" :aria-describedby="describedby" :aria-invalid="invalid || undefined" />
      </Field>
      <Field label="Memory limit" :error="ed.errors.memory" hint="For example 512m or 2g. Empty means no limit." v-slot="{ id, describedby, invalid }">
        <input :id="id" v-model="ed.form.memory" class="ce-input" type="text" spellcheck="false" autocomplete="off" placeholder="no limit" :aria-describedby="describedby" :aria-invalid="invalid || undefined" />
      </Field>
      <Field label="Memory + swap limit" :error="ed.errors.memory_swap" hint="Total with swap. -1 is unlimited swap; empty is Docker's default." v-slot="{ id, describedby, invalid }">
        <input :id="id" v-model="ed.form.memory_swap" class="ce-input" type="text" spellcheck="false" autocomplete="off" placeholder="default" :aria-describedby="describedby" :aria-invalid="invalid || undefined" />
      </Field>
      <Field label="CPUs" :error="ed.errors.cpus" hint="For example 1.5. Empty means no limit." v-slot="{ id, describedby, invalid }">
        <input :id="id" v-model="ed.form.cpus" class="ce-input" type="text" inputmode="decimal" placeholder="no limit" :aria-describedby="describedby" :aria-invalid="invalid || undefined" />
      </Field>
      <Field label="CPU shares" :error="ed.errors.cpu_shares" hint="Relative weight; Docker's default is 1024." v-slot="{ id, describedby, invalid }">
        <input :id="id" v-model="ed.form.cpu_shares" class="ce-input" type="text" inputmode="numeric" placeholder="default" :aria-describedby="describedby" :aria-invalid="invalid || undefined" />
      </Field>
      <Field label="Process limit" :error="ed.errors.pids_limit" hint="Maximum number of processes. Empty means no limit." v-slot="{ id, describedby, invalid }">
        <input :id="id" v-model="ed.form.pids_limit" class="ce-input" type="text" inputmode="numeric" placeholder="no limit" :aria-describedby="describedby" :aria-invalid="invalid || undefined" />
      </Field>
    </div>
  </section>
</template>

<script setup>
import Field from '../Field.vue';
import { useEditor } from '../editorContext.js';
import '../editor.css';

const ed = useEditor();
</script>
