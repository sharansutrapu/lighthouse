<template>
  <div v-if="operation && operation.params && operation.params.length" class="au-stack">
    <div v-for="p in operation.params" :key="p.name" class="au-field">
      <template v-if="p.type === 'container' && mode === 'rule' && containerTrigger">
        <fieldset class="au-fieldset">
          <legend>{{ p.label || p.name }}<span v-if="p.required"> *</span></legend>
          <label class="au-choice" :class="{ selected: choiceOf(p) === 'trigger' }">
            <input type="radio" :name="`${idPrefix}-${p.name}`" :checked="choiceOf(p) === 'trigger'" @change="chooseTriggering(p)" />
            <div><strong>The container that triggered the rule</strong><span>Filled in when the rule fires.</span></div>
          </label>
          <label class="au-choice" :class="{ selected: choiceOf(p) === 'fixed' }">
            <input type="radio" :name="`${idPrefix}-${p.name}`" :checked="choiceOf(p) === 'fixed'" @change="chooseFixed(p)" />
            <div><strong>A specific container</strong><span>Always act on the same one.</span></div>
          </label>
          <input
            v-if="choiceOf(p) === 'fixed'"
            :id="`${idPrefix}-${p.name}`"
            class="au-input"
            :value="modelValue[p.name] ?? ''"
            :aria-invalid="!!errors[`param:${p.name}`]"
            :aria-label="`${p.label || p.name}: container name or ID`"
            placeholder="Container name or ID"
            @input="set(p.name, $event.target.value)"
          />
        </fieldset>
      </template>

      <template v-else-if="p.type === 'bool'">
        <label class="au-check">
          <input type="checkbox" :checked="modelValue[p.name] === 'true'" @change="set(p.name, $event.target.checked ? 'true' : '')" />
          <span><strong>{{ p.label || p.name }}</strong><span v-if="p.help" class="au-help"> {{ p.help }}</span></span>
        </label>
      </template>

      <template v-else-if="p.type === 'enum'">
        <label :for="`${idPrefix}-${p.name}`">{{ p.label || p.name }}<span v-if="p.required"> *</span></label>
        <select :id="`${idPrefix}-${p.name}`" class="au-input" :value="modelValue[p.name] ?? ''" :aria-invalid="!!errors[`param:${p.name}`]" @change="set(p.name, $event.target.value)">
          <option value=""></option>
          <option v-for="e in p.enum" :key="e" :value="e">{{ e }}</option>
        </select>
      </template>

      <template v-else>
        <label :for="`${idPrefix}-${p.name}`">{{ p.label || p.name }}<span v-if="p.required"> *</span></label>
        <input
          :id="`${idPrefix}-${p.name}`"
          class="au-input"
          :value="modelValue[p.name] ?? ''"
          :inputmode="p.type === 'int' ? 'numeric' : undefined"
          :placeholder="p.help"
          :aria-invalid="!!errors[`param:${p.name}`]"
          @input="set(p.name, $event.target.value)"
        />
        <div v-if="mode === 'rule' && placeholdersFor(p).length" class="au-row" role="group" :aria-label="`Insert a placeholder into ${p.label || p.name}`">
          <span class="au-help">Insert:</span>
          <button v-for="name in placeholdersFor(p)" :key="name" type="button" class="au-pill" @click="insert(p.name, name)">{{ tokenOf(name) }}</button>
        </div>
      </template>

      <p v-if="errors[`param:${p.name}`]" class="au-error" role="alert">{{ errors[`param:${p.name}`] }}</p>
    </div>
  </div>
  <p v-else-if="operation" class="au-help">This operation takes no parameters.</p>
</template>

<script setup>
// The typed parameter form of an operation. In a rule a text value may hold the
// {{container}}, {{node}} and {{reason}} placeholders; a schedule has fixed values.
import { reactive, watch } from 'vue';

const props = defineProps({
  operation: { type: Object, default: null },
  modelValue: { type: Object, required: true },
  errors: { type: Object, default: () => ({}) },
  mode: { type: String, default: 'rule' },
  containerTrigger: { type: Boolean, default: false },
  idPrefix: { type: String, default: 'param' },
});
const emit = defineEmits(['update:modelValue']);

const forced = reactive({});

// A remembered choice belongs to one operation's parameter.
watch(() => props.operation?.id, () => {
  for (const key of Object.keys(forced)) delete forced[key];
});

const set = (name, value) => emit('update:modelValue', { ...props.modelValue, [name]: value });

function choiceOf(p) {
  if (forced[p.name]) return forced[p.name];
  const value = props.modelValue[p.name];
  return value && value !== '{{container}}' ? 'fixed' : 'trigger';
}

function chooseTriggering(p) {
  forced[p.name] = 'trigger';
  set(p.name, '{{container}}');
}

function chooseFixed(p) {
  forced[p.name] = 'fixed';
  if (props.modelValue[p.name] === '{{container}}') set(p.name, '');
}

function placeholdersFor(p) {
  if (p.type === 'container' || p.type === 'int') return [];
  return props.containerTrigger ? ['container', 'node', 'reason'] : ['node', 'reason'];
}

function insert(name, placeholder) {
  set(name, `${props.modelValue[name] ?? ''}${tokenOf(placeholder)}`);
}

// tokenOf spells a placeholder as it is typed into a value.
const tokenOf = (name) => `{{${name}}}`;
</script>
