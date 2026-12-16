<template>
  <section id="section-basics" class="ce-card" aria-labelledby="h-basics">
    <h2 id="h-basics">Basics</h2>
    <p class="ce-card-sub">What the container runs and how it is started.</p>
    <div class="ce-grid">
      <Field class="ce-span-all" label="Image" required :error="ed.errors.image" hint="Changing the image recreates the container. LightHouse does not pull images here, so pull the new one first." v-slot="{ id, describedby, invalid }">
        <input :id="id" v-model="ed.form.image" class="ce-input ce-mono" type="text" spellcheck="false" autocomplete="off" :aria-describedby="describedby" :aria-invalid="invalid || undefined" />
      </Field>
      <Field label="Name" required :error="ed.errors.name" hint="Changing the name here recreates the container; use Rename for a quick rename." v-slot="{ id, describedby, invalid }">
        <input :id="id" v-model="ed.form.name" class="ce-input ce-mono" type="text" maxlength="128" spellcheck="false" autocomplete="off" :aria-describedby="describedby" :aria-invalid="invalid || undefined" />
      </Field>
      <Field label="User" :error="ed.errors.user" hint="A user or uid, optionally followed by :group." v-slot="{ id, describedby, invalid }">
        <input :id="id" v-model="ed.form.user" class="ce-input ce-mono" type="text" spellcheck="false" autocomplete="off" placeholder="1000:1000" :aria-describedby="describedby" :aria-invalid="invalid || undefined" />
      </Field>
      <Field class="ce-span-all" label="Command" :error="ed.errors.command" hint="Written like a shell command line: quotes group words. Empty uses the image's own command." v-slot="{ id, describedby, invalid }">
        <input :id="id" v-model="ed.form.command" class="ce-input ce-mono" type="text" spellcheck="false" autocomplete="off" placeholder="nginx -g 'daemon off;'" :aria-describedby="describedby" :aria-invalid="invalid || undefined" />
      </Field>
      <Field class="ce-span-all" label="Entrypoint" :error="ed.errors.entrypoint" hint="Empty uses the image's own entrypoint. Type '' to clear it." v-slot="{ id, describedby, invalid }">
        <input :id="id" v-model="ed.form.entrypoint" class="ce-input ce-mono" type="text" spellcheck="false" autocomplete="off" :aria-describedby="describedby" :aria-invalid="invalid || undefined" />
      </Field>
      <Field label="Working directory" :error="ed.errors.working_dir" v-slot="{ id, describedby, invalid }">
        <input :id="id" v-model="ed.form.working_dir" class="ce-input ce-mono" type="text" spellcheck="false" autocomplete="off" placeholder="/app" :aria-describedby="describedby" :aria-invalid="invalid || undefined" />
      </Field>
      <Field label="Host name" :error="ed.errors.hostname" v-slot="{ id, describedby, invalid }">
        <input :id="id" v-model="ed.form.hostname" class="ce-input ce-mono" type="text" spellcheck="false" autocomplete="off" :aria-describedby="describedby" :aria-invalid="invalid || undefined" />
      </Field>
      <Field label="Domain name" :error="ed.errors.domainname" v-slot="{ id, describedby, invalid }">
        <input :id="id" v-model="ed.form.domainname" class="ce-input ce-mono" type="text" spellcheck="false" autocomplete="off" :aria-describedby="describedby" :aria-invalid="invalid || undefined" />
      </Field>
      <Field label="Stop signal" :error="ed.errors.stop_signal" v-slot="{ id, describedby, invalid }">
        <input :id="id" v-model="ed.form.stop_signal" class="ce-input ce-mono" type="text" spellcheck="false" autocomplete="off" placeholder="SIGTERM" :aria-describedby="describedby" :aria-invalid="invalid || undefined" />
      </Field>
      <Field label="Stop timeout (seconds)" :error="ed.errors.stop_timeout" hint="How long Docker waits before killing the container." v-slot="{ id, describedby, invalid }">
        <input :id="id" v-model="ed.form.stop_timeout" class="ce-input" type="text" inputmode="numeric" placeholder="10" :aria-describedby="describedby" :aria-invalid="invalid || undefined" />
      </Field>
      <Field label="Init process" hint="Runs a tiny init as PID 1 to reap zombie processes." v-slot="{ id }">
        <select :id="id" v-model="ed.form.init" class="ce-input">
          <option value="">Use the daemon's default</option>
          <option value="true">Enabled</option>
          <option value="false">Disabled</option>
        </select>
      </Field>
    </div>
    <div class="ce-grid" style="margin-top: 0.9rem">
      <label class="ce-check"><input v-model="ed.form.tty" type="checkbox" /><span>Allocate a pseudo-TTY (<code>-t</code>)</span></label>
      <label class="ce-check"><input v-model="ed.form.stdin_open" type="checkbox" /><span>Keep stdin open (<code>-i</code>)</span></label>
    </div>
  </section>
</template>

<script setup>
import Field from '../Field.vue';
import { useEditor } from '../editorContext.js';
import '../editor.css';

const ed = useEditor();
</script>
