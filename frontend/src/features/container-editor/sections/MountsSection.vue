<template>
  <section id="section-mounts" class="ce-card" aria-labelledby="h-mounts">
    <h2 id="h-mounts">Mounts</h2>
    <p class="ce-card-sub">
      Volumes, host folders and in-memory file systems. Named volumes and host folders keep their data when the container is
      recreated; anonymous volumes do not.
    </p>
    <RowList
      :rows="ed.form.mounts"
      item-label="Mount"
      add-label="Add mount"
      empty-text="No mounts."
      @add="ed.form.mounts.push(newMountRow())"
      @remove="(index) => ed.form.mounts.splice(index, 1)"
    >
      <template #default="{ row, index }">
        <Field label="Type" v-slot="{ id }">
          <select :id="id" v-model="row.type" class="ce-input">
            <option value="volume">Volume</option>
            <option value="bind">Host folder (bind)</option>
            <option value="tmpfs">Temporary (tmpfs)</option>
          </select>
        </Field>
        <Field
          v-if="row.type !== 'tmpfs'"
          :label="row.type === 'bind' ? 'Host path' : 'Volume name'"
          :error="ed.errors[`mounts.${index}.source`] || bindDanger(row)"
          :hint="row.type === 'volume' && !row.source.trim() ? 'Empty means an anonymous volume: its data is not carried over when the container is recreated.' : ''"
          v-slot="{ id, describedby, invalid }"
        >
          <input :id="id" v-model="row.source" class="ce-input ce-mono" type="text" spellcheck="false" autocomplete="off" :placeholder="row.type === 'bind' ? '/srv/data' : 'my-volume'" :aria-describedby="describedby" :aria-invalid="invalid || undefined" />
        </Field>
        <Field label="Container path" required :error="ed.errors[`mounts.${index}.target`]" v-slot="{ id, describedby, invalid }">
          <input :id="id" v-model="row.target" class="ce-input ce-mono" type="text" spellcheck="false" autocomplete="off" placeholder="/data" :aria-describedby="describedby" :aria-invalid="invalid || undefined" />
        </Field>
        <Field v-if="row.type === 'tmpfs'" label="Options" :error="ed.errors[`mounts.${index}.options`]" hint="For example size=64m,mode=1777" v-slot="{ id, describedby, invalid }">
          <input :id="id" v-model="row.options" class="ce-input ce-mono" type="text" spellcheck="false" autocomplete="off" :aria-describedby="describedby" :aria-invalid="invalid || undefined" />
        </Field>
        <template v-else>
          <Field v-if="row.type === 'bind'" label="Propagation" v-slot="{ id }">
            <select :id="id" v-model="row.propagation" class="ce-input">
              <option value="">Default</option>
              <option v-for="mode in BIND_PROPAGATIONS" :key="mode" :value="mode">{{ mode }}</option>
            </select>
          </Field>
          <Field label="SELinux label" v-slot="{ id }">
            <select :id="id" v-model="row.selinux" class="ce-input">
              <option value="">None</option>
              <option value="z">z (shared)</option>
              <option value="Z">Z (private)</option>
            </select>
          </Field>
          <label class="ce-check"><input v-model="row.read_only" type="checkbox" /><span>Read-only</span></label>
          <label v-if="row.type === 'volume'" class="ce-check"><input v-model="row.no_copy" type="checkbox" /><span>Do not copy image data into a new volume</span></label>
        </template>
      </template>
    </RowList>
  </section>
</template>

<script setup>
import Field from '../Field.vue';
import RowList from '../RowList.vue';
import { useEditor } from '../editorContext.js';
import { newMountRow } from '../editorForm.js';
import { BIND_PROPAGATIONS, sensitiveBindReason } from '../editorValidate.js';
import '../editor.css';

const ed = useEditor();

// Mounting the Docker socket or the host's root hands over the host, so only an
// administrator may add such a mount (one the container already has stays).
function bindDanger(row) {
  if (ed.canDanger || row.type !== 'bind') return '';
  const why = sensitiveBindReason(row.source.trim());
  if (!why) return '';
  const had = (ed.baseline?.mounts || []).some((m) => m.type === 'bind' && m.source === row.source.trim() && m.target === row.target.trim());
  return had ? '' : `Only an administrator may mount this path: ${why}.`;
}
</script>
