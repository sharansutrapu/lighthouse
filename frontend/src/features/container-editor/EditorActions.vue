<template>
  <template v-if="available">
    <router-link :to="`/containers/${container.id}/edit`" class="ce-chip">
      <AppIcon :elements="PENCIL" :size="16" />
      <span>Edit</span>
    </router-link>
    <button type="button" class="ce-chip" @click="dialog = 'duplicate'">
      <AppIcon name="copy" :size="16" />
      <span>Duplicate</span>
    </button>
    <button type="button" class="ce-chip" @click="dialog = 'rename'">
      <AppIcon :elements="TAG" :size="16" />
      <span>Rename</span>
    </button>

    <DuplicateDialog
      v-if="dialog === 'duplicate'"
      :container="container"
      @close="dialog = ''"
      @created="openCopy"
    />
    <RenameDialog
      v-if="dialog === 'rename'"
      :container="container"
      @close="dialog = ''"
      @renamed="afterRename"
    />
  </template>
</template>

<script setup>
// Edit, Duplicate and Rename buttons for a container's action row. Hidden for
// the LightHouse platform container and for containers on another node, which
// cannot be edited.
import { computed, ref } from 'vue';
import { useRouter } from 'vue-router';
import AppIcon from '../../components/AppIcon.vue';
import { fetchContainers } from '../../composables/useContainers';
import { showToast } from '../../utils/sharedState';
import DuplicateDialog from './DuplicateDialog.vue';
import RenameDialog from './RenameDialog.vue';
import './editor.css';

const props = defineProps({
  container: { type: Object, required: true },
});

const router = useRouter();
const dialog = ref('');

const PENCIL = [
  { tag: 'path', attrs: { d: 'M12 20h9' } },
  { tag: 'path', attrs: { d: 'M16.5 3.5a2.1 2.1 0 0 1 3 3L7 19l-4 1 1-4Z' } },
];
const TAG = [
  { tag: 'path', attrs: { d: 'M20.6 13.4 13.4 20.6a2 2 0 0 1-2.8 0L3 13V3h10l7.6 7.6a2 2 0 0 1 0 2.8Z' } },
  { tag: 'circle', attrs: { cx: '7.5', cy: '7.5', r: '1' } },
];

const available = computed(() => !props.container?.is_platform && !props.container?.is_remote && !!props.container?.id);

function openCopy(result) {
  dialog.value = '';
  fetchContainers();
  router.push(`/containers/${result.newId}`);
}

function afterRename(newName) {
  dialog.value = '';
  fetchContainers();
  showToast('Renamed', `The container is now called ${newName}`, 'success');
}
</script>
