<template>
  <section id="section-labels" class="ce-card" aria-labelledby="h-labels">
    <h2 id="h-labels">Labels</h2>
    <p class="ce-card-sub">Metadata other tools read. Labels owned by Docker Compose or Swarm are shown but cannot be edited here.</p>
    <RowList
      :rows="ed.form.labels"
      item-label="Label"
      add-label="Add label"
      empty-text="No labels."
      :can-remove="(row) => !row.locked"
      :remove-reason="() => 'This label is managed by Compose or Swarm.'"
      @add="ed.form.labels.push({ ...newPairRow(), locked: false })"
      @remove="(index) => ed.form.labels.splice(index, 1)"
    >
      <template #default="{ row, index }">
        <Field label="Name" :error="ed.errors[`labels.${index}.key`]" v-slot="{ id, describedby, invalid }">
          <input :id="id" v-model="row.key" class="ce-input ce-mono" type="text" spellcheck="false" autocomplete="off" placeholder="com.example.team" :disabled="row.locked" :aria-describedby="describedby" :aria-invalid="invalid || undefined" />
        </Field>
        <Field label="Value" :hint="row.locked ? 'Managed by Compose or Swarm' : ''" v-slot="{ id, describedby }">
          <input :id="id" v-model="row.value" class="ce-input ce-mono" type="text" spellcheck="false" autocomplete="off" :disabled="row.locked" :aria-describedby="describedby" />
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
</script>
