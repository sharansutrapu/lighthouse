<template>
  <section id="section-health" class="ce-card" aria-labelledby="h-health">
    <h2 id="h-health">Health</h2>
    <p class="ce-card-sub">
      A healthcheck lets Docker, and the editor's health gate, tell whether the container actually works. After a recreate the new
      container must be healthy before the old one is removed.
    </p>
    <div class="ce-grid">
      <Field label="Healthcheck" class="ce-span-all" v-slot="{ id }">
        <select :id="id" v-model="ed.form.health.mode" class="ce-input">
          <option value="inherit">Use the image's healthcheck (if it has one)</option>
          <option value="custom">Custom healthcheck</option>
          <option value="none">Disabled</option>
        </select>
      </Field>

      <template v-if="ed.form.health.mode === 'custom'">
        <Field label="Run the command as" v-slot="{ id }">
          <select :id="id" v-model="ed.form.health.kind" class="ce-input">
            <option value="shell">Shell command (sh -c)</option>
            <option value="exec">Program and arguments</option>
          </select>
        </Field>
        <Field class="ce-span-all" label="Command" :error="ed.errors['health.command']" :hint="ed.form.health.kind === 'exec' ? 'A program followed by its arguments; quotes group words.' : 'Exit code 0 means healthy.'" v-slot="{ id, describedby, invalid }">
          <input :id="id" v-model="ed.form.health.command" class="ce-input ce-mono" type="text" spellcheck="false" autocomplete="off" placeholder="curl -f http://localhost/ || exit 1" :aria-describedby="describedby" :aria-invalid="invalid || undefined" />
        </Field>
        <Field label="Interval" :error="ed.errors['health.interval']" hint="Between checks, e.g. 30s" v-slot="{ id, describedby, invalid }">
          <input :id="id" v-model="ed.form.health.interval" class="ce-input" type="text" spellcheck="false" autocomplete="off" placeholder="30s" :aria-describedby="describedby" :aria-invalid="invalid || undefined" />
        </Field>
        <Field label="Timeout" :error="ed.errors['health.timeout']" hint="Per check, e.g. 5s" v-slot="{ id, describedby, invalid }">
          <input :id="id" v-model="ed.form.health.timeout" class="ce-input" type="text" spellcheck="false" autocomplete="off" placeholder="30s" :aria-describedby="describedby" :aria-invalid="invalid || undefined" />
        </Field>
        <Field label="Start period" :error="ed.errors['health.start_period']" hint="Failures are ignored while starting" v-slot="{ id, describedby, invalid }">
          <input :id="id" v-model="ed.form.health.start_period" class="ce-input" type="text" spellcheck="false" autocomplete="off" placeholder="0s" :aria-describedby="describedby" :aria-invalid="invalid || undefined" />
        </Field>
        <Field label="Start interval" :error="ed.errors['health.start_interval']" hint="Between checks during the start period" v-slot="{ id, describedby, invalid }">
          <input :id="id" v-model="ed.form.health.start_interval" class="ce-input" type="text" spellcheck="false" autocomplete="off" placeholder="5s" :aria-describedby="describedby" :aria-invalid="invalid || undefined" />
        </Field>
        <Field label="Retries" :error="ed.errors['health.retries']" hint="Failures before unhealthy" v-slot="{ id, describedby, invalid }">
          <input :id="id" v-model="ed.form.health.retries" class="ce-input" type="text" inputmode="numeric" placeholder="3" :aria-describedby="describedby" :aria-invalid="invalid || undefined" />
        </Field>
      </template>
    </div>
  </section>
</template>

<script setup>
import Field from '../Field.vue';
import { useEditor } from '../editorContext.js';
import '../editor.css';

const ed = useEditor();
</script>
