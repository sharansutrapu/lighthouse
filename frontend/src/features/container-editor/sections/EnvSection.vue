<template>
  <section id="section-env" class="ce-card" aria-labelledby="h-env">
    <h2 id="h-env">Environment</h2>
    <p class="ce-card-sub">
      Variables the container starts with. Values of secret-looking variables (passwords, tokens, keys) are never shown here:
      leave them as they are to keep them, or replace them with a new value.
    </p>
    <RowList
      :rows="ed.form.env"
      item-label="Variable"
      add-label="Add variable"
      empty-text="No environment variables."
      @add="ed.form.env.push(newEnvRow())"
      @remove="(index) => ed.form.env.splice(index, 1)"
    >
      <template #default="{ row, index }">
        <Field label="Name" :error="ed.errors[`env.${index}.key`]" v-slot="{ id, describedby, invalid }">
          <input :id="id" v-model="row.key" class="ce-input ce-mono" type="text" spellcheck="false" autocomplete="off" placeholder="LOG_LEVEL" :disabled="row.masked" :aria-describedby="describedby" :aria-invalid="invalid || undefined" />
        </Field>
        <Field label="Value" :hint="row.wasMasked && !row.masked && row.value === '' ? 'Empty: the variable will be set to an empty value. Choose Keep old to keep the existing secret.' : ''" v-slot="{ id, describedby }">
          <div v-if="row.masked" class="ce-tag-add">
            <input :id="id" class="ce-input" type="text" value="" placeholder="hidden, kept as it is" disabled :aria-describedby="describedby" />
            <button type="button" class="ce-btn ce-btn-secondary ce-btn-sm" :aria-label="`Replace the value of ${row.key}`" @click="replaceSecret(row)">Replace</button>
          </div>
          <div v-else class="ce-tag-add">
            <input
              :id="id"
              v-model="row.value"
              class="ce-input ce-mono"
              :type="looksSecret(row.key) && !row.reveal ? 'password' : 'text'"
              spellcheck="false"
              autocomplete="off"
              placeholder="value"
              :aria-describedby="describedby"
            />
            <button v-if="looksSecret(row.key)" type="button" class="ce-btn ce-btn-secondary ce-btn-sm" :aria-pressed="!!row.reveal" :aria-label="`Show the value of ${row.key || 'the variable'}`" @click="row.reveal = !row.reveal">
              {{ row.reveal ? 'Hide' : 'Show' }}
            </button>
            <button v-if="row.wasMasked" type="button" class="ce-btn ce-btn-secondary ce-btn-sm" :aria-label="`Keep the existing value of ${row.key}`" @click="keepSecret(row)">Keep old</button>
          </div>
        </Field>
      </template>
    </RowList>
  </section>
</template>

<script setup>
import Field from '../Field.vue';
import RowList from '../RowList.vue';
import { useEditor } from '../editorContext.js';
import { looksSecret, newEnvRow } from '../editorForm.js';
import '../editor.css';

const ed = useEditor();

function replaceSecret(row) {
  row.masked = false;
  row.value = '';
}

function keepSecret(row) {
  row.masked = true;
  row.value = '';
  row.reveal = false;
}
</script>
