<template>
  <section id="section-networks" class="ce-card" aria-labelledby="h-networks">
    <h2 id="h-networks">Networks</h2>
    <p class="ce-card-sub">
      How the container connects. Every attachment, with its aliases and fixed addresses, is kept when the container is recreated.
    </p>
    <div class="ce-grid">
      <Field label="Network mode" :hint="modeHint" v-slot="{ id, describedby }">
        <select :id="id" v-model="ed.form.network_mode" class="ce-input" :aria-describedby="describedby">
          <option v-for="option in modeOptions" :key="option.value" :value="option.value" :disabled="option.disabled || hostLocked(option.value)">
            {{ option.label }}{{ hostLocked(option.value) ? ' (administrators only)' : '' }}
          </option>
        </select>
      </Field>
    </div>

    <template v-if="ownsNetwork">
      <h3 class="ce-sub-title">Attached networks</h3>
      <RowList
        :rows="ed.form.networks"
        item-label="Network"
        add-label="Attach network"
        empty-text="Not attached to any network."
        :can-remove="(row) => !isPrimaryNetwork(ed.form, row)"
        :remove-reason="() => 'This is the primary network. Choose another network mode first.'"
        @add="ed.form.networks.push(newNetworkRow())"
        @remove="(index) => ed.form.networks.splice(index, 1)"
      >
        <template #default="{ row, index }">
          <Field label="Network" required :error="ed.errors[`networks.${index}.name`]" :hint="isPrimaryNetwork(ed.form, row) ? 'Primary network' : ''" v-slot="{ id, describedby, invalid }">
            <input :id="id" v-model="row.name" class="ce-input ce-mono" type="text" spellcheck="false" autocomplete="off" :list="knownNetworks.length ? 'ce-network-names' : undefined" :disabled="isPrimaryNetwork(ed.form, row)" :aria-describedby="describedby" :aria-invalid="invalid || undefined" />
          </Field>
          <Field label="Aliases" :error="ed.errors[`networks.${index}.aliases`]" hint="Comma-separated DNS names" v-slot="{ id, describedby, invalid }">
            <input :id="id" v-model="row.aliases" class="ce-input ce-mono" type="text" spellcheck="false" autocomplete="off" placeholder="api, web-api" :aria-describedby="describedby" :aria-invalid="invalid || undefined" />
          </Field>
          <Field label="IPv4 address" :error="ed.errors[`networks.${index}.ipv4`]" v-slot="{ id, describedby, invalid }">
            <input :id="id" v-model="row.ipv4" class="ce-input ce-mono" type="text" spellcheck="false" autocomplete="off" placeholder="automatic" :aria-describedby="describedby" :aria-invalid="invalid || undefined" />
          </Field>
          <Field label="IPv6 address" :error="ed.errors[`networks.${index}.ipv6`]" v-slot="{ id, describedby, invalid }">
            <input :id="id" v-model="row.ipv6" class="ce-input ce-mono" type="text" spellcheck="false" autocomplete="off" placeholder="automatic" :aria-describedby="describedby" :aria-invalid="invalid || undefined" />
          </Field>
        </template>
      </RowList>
      <datalist v-if="knownNetworks.length" id="ce-network-names">
        <option v-for="name in knownNetworks" :key="name" :value="name" />
      </datalist>
    </template>
    <p v-else class="ce-hint" style="margin-top: 0.75rem">Networks cannot be attached while the network mode is host, none or another container's.</p>

    <h3 class="ce-sub-title">DNS servers</h3>
    <TagList v-model="ed.form.dns" label="DNS servers" placeholder="1.1.1.1" :check="checkIP" />
    <h3 class="ce-sub-title">Extra hosts</h3>
    <TagList v-model="ed.form.extra_hosts" label="Extra hosts" placeholder="db.internal:10.0.0.5" hint="name:ip, or name:host-gateway for the Docker host." :check="checkHost" />
  </section>
</template>

<script setup>
import { computed, onMounted, ref } from 'vue';
import { api } from '../../_shared/api.js';
import Field from '../Field.vue';
import RowList from '../RowList.vue';
import TagList from '../TagList.vue';
import { useEditor } from '../editorContext.js';
import { isPrimaryNetwork, networkModeOptions, newNetworkRow, ownsNetworkNamespace } from '../editorForm.js';
import { isIP } from '../editorUnits.js';
import '../editor.css';

const ed = useEditor();

const modeOptions = computed(() => networkModeOptions(ed.form));
const ownsNetwork = computed(() => ownsNetworkNamespace(ed.form.network_mode));
const modeHint = computed(() => (ed.canDanger ? '' : 'Host networking is only available to administrators.'));

// A non-administrator cannot switch a container to the host network.
const hostLocked = (value) => value === 'host' && !ed.canDanger && ed.baseline?.network_mode !== 'host';

const checkIP = (value) => (isIP(value) ? '' : 'Enter an IP address.');
const checkHost = (value) => {
  const [host, ...rest] = value.split(':');
  const ip = rest.join(':').replace(/^\[|\]$/g, '');
  return /^[a-zA-Z0-9]([a-zA-Z0-9.-]*[a-zA-Z0-9])?$/.test(host) && (isIP(ip) || ip === 'host-gateway') ? '' : 'Use name:ip, for example db.internal:10.0.0.5.';
};

// Existing network names are offered as suggestions; the server checks them anyway.
const knownNetworks = ref([]);
onMounted(async () => {
  const res = await api('/api/networks');
  if (!res.ok) return;
  const list = Array.isArray(res.data) ? res.data : res.data?.Items || res.data?.items || [];
  knownNetworks.value = [...new Set(list.map((n) => n?.Name || n?.name).filter((n) => typeof n === 'string' && n))].sort();
});
</script>
