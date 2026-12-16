<template>
  <section id="section-ports" class="ce-card" aria-labelledby="h-ports">
    <h2 id="h-ports">Ports</h2>
    <p class="ce-card-sub">Container ports published on the Docker host. Leave the host port empty to let Docker pick a free one.</p>
    <RowList
      :rows="ed.form.ports"
      item-label="Port mapping"
      add-label="Add port"
      empty-text="No ports are published."
      @add="ed.form.ports.push(newPortRow())"
      @remove="(index) => ed.form.ports.splice(index, 1)"
    >
      <template #default="{ row, index }">
        <Field label="Host IP" :error="ed.errors[`ports.${index}.host_ip`]" v-slot="{ id, describedby, invalid }">
          <input :id="id" v-model="row.host_ip" class="ce-input ce-mono" type="text" spellcheck="false" autocomplete="off" placeholder="all interfaces" :aria-describedby="describedby" :aria-invalid="invalid || undefined" />
        </Field>
        <Field label="Host port" :error="ed.errors[`ports.${index}.host_port`]" v-slot="{ id, describedby, invalid }">
          <input :id="id" v-model="row.host_port" class="ce-input" type="text" inputmode="numeric" placeholder="random" :aria-describedby="describedby" :aria-invalid="invalid || undefined" />
        </Field>
        <Field label="Container port" required :error="ed.errors[`ports.${index}.container_port`]" v-slot="{ id, describedby, invalid }">
          <input :id="id" v-model="row.container_port" class="ce-input" type="text" inputmode="numeric" placeholder="80" :aria-describedby="describedby" :aria-invalid="invalid || undefined" />
        </Field>
        <Field label="Protocol" v-slot="{ id }">
          <select :id="id" v-model="row.protocol" class="ce-input">
            <option value="tcp">TCP</option>
            <option value="udp">UDP</option>
            <option value="sctp">SCTP</option>
          </select>
        </Field>
      </template>
    </RowList>

    <h3 class="ce-sub-title">Exposed, not published</h3>
    <TagList v-model="ed.form.expose" label="Exposed ports" placeholder="8080 or 53/udp" hint="Documents a port for other containers on the same network without opening it on the host." :normalize="normalizeExpose" :check="checkExpose" />
    <p v-for="(message, path) in exposeErrors" :key="path" class="ce-error" role="alert">{{ message }}</p>

    <label class="ce-check" style="margin-top: 0.9rem">
      <input v-model="ed.form.publish_all_ports" type="checkbox" />
      <span>Publish every exposed port on a random host port (<code>-P</code>)</span>
    </label>
  </section>
</template>

<script setup>
import { computed } from 'vue';
import Field from '../Field.vue';
import RowList from '../RowList.vue';
import TagList from '../TagList.vue';
import { useEditor } from '../editorContext.js';
import { newPortRow } from '../editorForm.js';
import '../editor.css';

const ed = useEditor();

// A bare port number means TCP, which is how the server stores it.
const normalizeExpose = (value) => {
  const text = value.trim().toLowerCase();
  return /^\d+$/.test(text) ? `${text}/tcp` : text;
};

const checkExpose = (value) => (/^\d{1,5}\/(tcp|udp|sctp)$/.test(value) && Number.parseInt(value, 10) >= 1 && Number.parseInt(value, 10) <= 65535
  ? ''
  : 'Use a port such as 8080 or 53/udp.');

const exposeErrors = computed(() => Object.fromEntries(Object.entries(ed.errors).filter(([path]) => path.startsWith('expose.'))));
</script>
