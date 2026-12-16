<template>
  <section id="section-logging" class="ce-card" aria-labelledby="h-logging">
    <h2 id="h-logging">Logging</h2>
    <p class="ce-card-sub">Where the container's output goes. Size limits keep log files from filling the disk.</p>
    <div class="ce-grid">
      <Field label="Log driver" :error="ed.errors.log_driver" hint="Empty uses the daemon's default." v-slot="{ id, describedby, invalid }">
        <input :id="id" v-model="ed.form.log_driver" class="ce-input ce-mono" type="text" list="ce-log-drivers" spellcheck="false" autocomplete="off" placeholder="json-file" :aria-describedby="describedby" :aria-invalid="invalid || undefined" />
        <datalist id="ce-log-drivers">
          <option v-for="driver in DRIVERS" :key="driver" :value="driver" />
        </datalist>
      </Field>
      <Field label="Maximum size of a log file" :error="ed.errors.log_max_size" hint="max-size, for example 10m" v-slot="{ id, describedby, invalid }">
        <input :id="id" v-model="ed.form.log_max_size" class="ce-input ce-mono" type="text" spellcheck="false" autocomplete="off" placeholder="10m" :aria-describedby="describedby" :aria-invalid="invalid || undefined" />
      </Field>
      <Field label="Number of log files to keep" :error="ed.errors.log_max_file" hint="max-file, for example 3" v-slot="{ id, describedby, invalid }">
        <input :id="id" v-model="ed.form.log_max_file" class="ce-input ce-mono" type="text" inputmode="numeric" spellcheck="false" autocomplete="off" placeholder="3" :aria-describedby="describedby" :aria-invalid="invalid || undefined" />
      </Field>
    </div>
    <h3 class="ce-sub-title">Other driver options</h3>
    <RowList
      :rows="ed.form.log_options"
      item-label="Log option"
      add-label="Add option"
      empty-text="No other options."
      @add="ed.form.log_options.push(newPairRow())"
      @remove="(index) => ed.form.log_options.splice(index, 1)"
    >
      <template #default="{ row, index }">
        <Field label="Option" :error="ed.errors[`log_options.${index}.key`]" v-slot="{ id, describedby, invalid }">
          <input :id="id" v-model="row.key" class="ce-input ce-mono" type="text" spellcheck="false" autocomplete="off" placeholder="labels" :aria-describedby="describedby" :aria-invalid="invalid || undefined" />
        </Field>
        <Field label="Value" v-slot="{ id }">
          <input :id="id" v-model="row.value" class="ce-input ce-mono" type="text" spellcheck="false" autocomplete="off" />
        </Field>
      </template>
    </RowList>
  </section>
</template>

<script setup>
import Field from '../Field.vue';
import RowList from '../RowList.vue';
import { useEditor } from '../editorContext.js';
import { newPairRow } from '../editorForm.js';
import '../editor.css';

const ed = useEditor();

const DRIVERS = ['json-file', 'local', 'journald', 'syslog', 'fluentd', 'gelf', 'awslogs', 'gcplogs', 'splunk', 'none'];
</script>
