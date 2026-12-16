<template>
  <section id="section-security" class="ce-card" aria-labelledby="h-security">
    <h2 id="h-security">Security</h2>
    <p class="ce-card-sub">
      Privileges, capabilities and devices. Settings that widen what the container can do to the host are marked and can only be
      added by an administrator.
    </p>

    <div class="ce-grid">
      <label class="ce-check"><input v-model="ed.form.read_only_rootfs" type="checkbox" /><span>Read-only root file system</span></label>
      <div>
        <label class="ce-check">
          <input v-model="ed.form.privileged" type="checkbox" :disabled="privilegedLocked" aria-describedby="ce-privileged-note" />
          <span>Privileged mode</span>
        </label>
        <p id="ce-privileged-note" class="ce-hint">
          Gives the container almost unrestricted access to the host.
          <span v-if="privilegedLocked" class="ce-lock">Only an administrator can turn this on.</span>
        </p>
      </div>
      <Field label="PID namespace" v-slot="{ id }">
        <select :id="id" v-model="ed.form.pid_mode" class="ce-input">
          <option value="">Private (default)</option>
          <option value="host" :disabled="hostLocked('pid_mode')">Host{{ hostLocked('pid_mode') ? ' (administrators only)' : '' }}</option>
          <option v-if="isShared(ed.form.pid_mode)" :value="ed.form.pid_mode" disabled>{{ ed.form.pid_mode }}</option>
        </select>
      </Field>
      <Field label="IPC namespace" v-slot="{ id }">
        <select :id="id" v-model="ed.form.ipc_mode" class="ce-input">
          <option value="">Daemon default</option>
          <option value="none">None</option>
          <option value="private">Private</option>
          <option value="shareable">Shareable</option>
          <option value="host" :disabled="hostLocked('ipc_mode')">Host{{ hostLocked('ipc_mode') ? ' (administrators only)' : '' }}</option>
          <option v-if="isShared(ed.form.ipc_mode)" :value="ed.form.ipc_mode" disabled>{{ ed.form.ipc_mode }}</option>
        </select>
      </Field>
    </div>

    <h3 class="ce-sub-title">Capabilities to add</h3>
    <TagList v-model="ed.form.cap_add" label="Capabilities to add" placeholder="NET_ADMIN" :suggestions="CAPABILITIES" :normalize="normalizeCap" :check="checkCapAdd" :is-dangerous="capNeedsAdmin" :hint="ed.canDanger ? 'Capabilities beyond Docker\'s default set are highlighted.' : 'Only an administrator can add capabilities beyond Docker\'s default set.'" />
    <h3 class="ce-sub-title">Capabilities to drop</h3>
    <TagList v-model="ed.form.cap_drop" label="Capabilities to drop" placeholder="ALL" :suggestions="['ALL', ...CAPABILITIES]" :normalize="normalizeCap" :check="checkCapDrop" />
    <h3 class="ce-sub-title">Security options</h3>
    <TagList v-model="ed.form.security_opt" label="Security options" placeholder="no-new-privileges:true" :check="checkSecurityOpt" :is-dangerous="securityOptNeedsAdmin" hint="For example no-new-privileges:true or seccomp=profile.json. Options that turn a protection off need an administrator." />

    <h3 class="ce-sub-title">Devices</h3>
    <RowList
      :rows="ed.form.devices"
      item-label="Device"
      add-label="Add device"
      empty-text="No host devices."
      :add-disabled="!ed.canDanger"
      @add="ed.form.devices.push(newDeviceRow())"
      @remove="(index) => ed.form.devices.splice(index, 1)"
    >
      <template #default="{ row, index }">
        <Field label="Host device" :error="ed.errors[`devices.${index}.host_path`]" v-slot="{ id, describedby, invalid }">
          <input :id="id" v-model="row.host_path" class="ce-input ce-mono" type="text" spellcheck="false" autocomplete="off" placeholder="/dev/fuse" :disabled="!ed.canDanger" :aria-describedby="describedby" :aria-invalid="invalid || undefined" />
        </Field>
        <Field label="Path in the container" v-slot="{ id }">
          <input :id="id" v-model="row.container_path" class="ce-input ce-mono" type="text" spellcheck="false" autocomplete="off" placeholder="same as host" :disabled="!ed.canDanger" />
        </Field>
        <Field label="Permissions" :error="ed.errors[`devices.${index}.permissions`]" hint="r, w and m" v-slot="{ id, describedby, invalid }">
          <input :id="id" v-model="row.permissions" class="ce-input ce-mono" type="text" spellcheck="false" autocomplete="off" placeholder="rwm" :disabled="!ed.canDanger" :aria-describedby="describedby" :aria-invalid="invalid || undefined" />
        </Field>
      </template>
      <template #after>
        <p v-if="!ed.canDanger" class="ce-lock">Only an administrator can give a container access to host devices. Existing ones can be removed.</p>
      </template>
    </RowList>

    <h3 class="ce-sub-title">Resource limits (ulimits)</h3>
    <RowList
      :rows="ed.form.ulimits"
      item-label="Ulimit"
      add-label="Add limit"
      empty-text="No ulimits."
      @add="ed.form.ulimits.push(newUlimitRow())"
      @remove="(index) => ed.form.ulimits.splice(index, 1)"
    >
      <template #default="{ row, index }">
        <Field label="Limit" :error="ed.errors[`ulimits.${index}.name`]" v-slot="{ id }">
          <select :id="id" v-model="row.name" class="ce-input">
            <option v-for="name in ULIMIT_NAMES" :key="name" :value="name">{{ name }}</option>
          </select>
        </Field>
        <Field label="Soft" :error="ed.errors[`ulimits.${index}.soft`]" v-slot="{ id, describedby, invalid }">
          <input :id="id" v-model="row.soft" class="ce-input" type="text" inputmode="numeric" placeholder="1024" :aria-describedby="describedby" :aria-invalid="invalid || undefined" />
        </Field>
        <Field label="Hard" v-slot="{ id }">
          <input :id="id" v-model="row.hard" class="ce-input" type="text" inputmode="numeric" placeholder="4096" />
        </Field>
      </template>
    </RowList>

    <h3 class="ce-sub-title">Kernel parameters (sysctls)</h3>
    <RowList
      :rows="ed.form.sysctls"
      item-label="Sysctl"
      add-label="Add sysctl"
      empty-text="No sysctls."
      @add="ed.form.sysctls.push(newPairRow())"
      @remove="(index) => ed.form.sysctls.splice(index, 1)"
    >
      <template #default="{ row, index }">
        <Field label="Name" :error="ed.errors[`sysctls.${index}.key`]" v-slot="{ id, describedby, invalid }">
          <input :id="id" v-model="row.key" class="ce-input ce-mono" type="text" spellcheck="false" autocomplete="off" placeholder="net.core.somaxconn" :aria-describedby="describedby" :aria-invalid="invalid || undefined" />
        </Field>
        <Field label="Value" v-slot="{ id }">
          <input :id="id" v-model="row.value" class="ce-input ce-mono" type="text" spellcheck="false" autocomplete="off" placeholder="1024" />
        </Field>
      </template>
    </RowList>
  </section>
</template>

<script setup>
import { computed } from 'vue';
import Field from '../Field.vue';
import RowList from '../RowList.vue';
import TagList from '../TagList.vue';
import { useEditor } from '../editorContext.js';
import { newDeviceRow, newPairRow, newUlimitRow } from '../editorForm.js';
import { ULIMIT_NAMES, capNeedsAdmin, normalizeCap, securityOptNeedsAdmin } from '../editorValidate.js';
import '../editor.css';

const ed = useEditor();

const CAPABILITIES = [
  'AUDIT_CONTROL', 'AUDIT_READ', 'AUDIT_WRITE', 'BLOCK_SUSPEND', 'BPF', 'CHECKPOINT_RESTORE', 'CHOWN', 'DAC_OVERRIDE',
  'DAC_READ_SEARCH', 'FOWNER', 'FSETID', 'IPC_LOCK', 'IPC_OWNER', 'KILL', 'LEASE', 'LINUX_IMMUTABLE', 'MAC_ADMIN',
  'MAC_OVERRIDE', 'MKNOD', 'NET_ADMIN', 'NET_BIND_SERVICE', 'NET_BROADCAST', 'NET_RAW', 'PERFMON', 'SETFCAP', 'SETGID',
  'SETPCAP', 'SETUID', 'SYSLOG', 'SYS_ADMIN', 'SYS_BOOT', 'SYS_CHROOT', 'SYS_MODULE', 'SYS_NICE', 'SYS_PACCT', 'SYS_PTRACE',
  'SYS_RAWIO', 'SYS_RESOURCE', 'SYS_TIME', 'SYS_TTY_CONFIG', 'WAKE_ALARM',
];

// Privileged mode can be switched off by anyone, but only an administrator may
// turn it on (a container that already has it can be put back).
const privilegedLocked = computed(() => !ed.canDanger && !ed.baseline?.privileged);
const hostLocked = (field) => !ed.canDanger && ed.baseline?.[field] !== 'host';
const isShared = (mode) => typeof mode === 'string' && mode.startsWith('container:');

const checkCapAdd = (value) => {
  if (value !== 'ALL' && !/^[A-Z][A-Z0-9_]{0,63}$/.test(value)) return `${value} is not a capability name.`;
  const had = (ed.baseline?.cap_add || []).includes(value);
  return !ed.canDanger && !had && capNeedsAdmin(value) ? `Only an administrator can add ${value}: it goes beyond Docker's default capabilities.` : '';
};
const checkCapDrop = (value) => (value === 'ALL' || /^[A-Z][A-Z0-9_]{0,63}$/.test(value) ? '' : `${value} is not a capability name.`);
const checkSecurityOpt = (value) => {
  const had = (ed.baseline?.security_opt || []).includes(value);
  return !ed.canDanger && !had && securityOptNeedsAdmin(value) ? 'Only an administrator can turn a protection off.' : '';
};
</script>
