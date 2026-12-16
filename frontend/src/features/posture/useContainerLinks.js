import { computed } from 'vue';
import { useContainers } from '../../composables/useContainers';
import { containerLinkMap } from './postureHelpers.js';

// useContainerLinks turns a container name into the path of its page. It reads
// the app's shared container list without joining its polling loop; call
// refresh() when the page loads, because a recreated container gets a new ID.
export function useContainerLinks() {
  const { containers, fetchContainers } = useContainers({ autoPoll: false });
  const ids = computed(() => containerLinkMap(containers.value));

  const linkFor = (name) => {
    const id = ids.value.get(name);
    return id ? `/containers/${encodeURIComponent(id)}` : '';
  };

  return { linkFor, refresh: fetchContainers };
}
