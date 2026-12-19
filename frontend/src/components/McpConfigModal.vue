<template>
  <div v-if="modelValue" class="modal-overlay" role="presentation" @click.self="close" @keydown="handleKeydown">
    <div
      ref="dialogRef"
      class="modal-content large"
      :class="sharedState.theme"
      role="dialog"
      aria-modal="true"
      aria-labelledby="mcp-config-title"
      tabindex="-1"
    >
      <div class="modal-header">
        <div class="modal-title-group">
          <svg viewBox="0 0 24 24" width="24" height="24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
            <path d="M12 22v-5"></path>
            <path d="M9 8V2"></path>
            <path d="M15 8V2"></path>
            <path d="M18 8v5a4 4 0 0 1-4 4h-4a4 4 0 0 1-4-4V8Z"></path>
          </svg>
          <h2 id="mcp-config-title">MCP Client Configuration</h2>
        </div>
        <button type="button" class="close-btn" aria-label="Close" @click="close">&times;</button>
      </div>

      <div class="modal-body">
        <p class="modal-description">
          Connect AI assistants and MCP clients (such as Claude Desktop or Cursor) to LightHouse using a Personal Access Token.
        </p>

        <div class="mcp-section">
          <h3>SSE Endpoint</h3>
          <div class="endpoint-display">
            <code>{{ sseEndpoint }}</code>
            <button type="button" class="copy-btn" aria-label="Copy endpoint URL" @click="copyText(sseEndpoint, 'Endpoint URL copied to clipboard!')" title="Copy Endpoint">
              <svg viewBox="0 0 24 24" width="16" height="16" fill="none" stroke="currentColor" stroke-width="2">
                <rect x="9" y="9" width="13" height="13" rx="2" ry="2"></rect>
                <path d="M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1"></path>
              </svg>
            </button>
          </div>
        </div>

        <div class="mcp-section">
          <h3>Client Configuration Snippet</h3>
          <p class="snippet-desc">
            Add this to your Claude Desktop or Cursor configuration and replace <code>&lt;YOUR_TOKEN&gt;</code> with a Personal Access Token:
          </p>
          <div class="code-block-wrapper">
            <pre><code>{{ mcpConfigSnippet }}</code></pre>
            <button type="button" class="copy-btn snippet-copy" aria-label="Copy MCP configuration" @click="copyText(mcpConfigSnippet, 'MCP configuration copied to clipboard!')" title="Copy Config">
              <svg viewBox="0 0 24 24" width="16" height="16" fill="none" stroke="currentColor" stroke-width="2">
                <rect x="9" y="9" width="13" height="13" rx="2" ry="2"></rect>
                <path d="M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1"></path>
              </svg>
            </button>
          </div>
        </div>

        <div class="pat-callout">
          <div class="pat-callout-copy">
            <h3>Personal Access Tokens</h3>
            <p class="snippet-desc">
              Create, scope, and revoke Personal Access Tokens (with expiry and IP allow-lists) from your Account &amp; security page.
            </p>
          </div>
          <button type="button" class="btn btn-primary" @click="goToAccount">
            Manage Access Tokens
          </button>
        </div>
      </div>
    </div>
  </div>
</template>

<script setup>
// Modal showing the ready-to-paste MCP client configuration snippet and SSE
// endpoint. Personal access token creation and revocation live on /account.
import { computed, nextTick, ref, watch } from 'vue';
import { useRouter } from 'vue-router';
import { sharedState, showToast } from '../utils/sharedState';
import { buildMcpConfig } from '../features/identity/helpers';

const props = defineProps({
  modelValue: Boolean
});

const emit = defineEmits(['update:modelValue']);
const router = useRouter();

const origin = computed(() => (typeof window !== 'undefined' ? window.location.origin : ''));
const sseEndpoint = computed(() => `${origin.value}/api/mcp/sse`);
const mcpConfigSnippet = computed(() => buildMcpConfig(origin.value));

const dialogRef = ref(null);
let previousActiveElement = null;

const close = () => {
  emit('update:modelValue', false);
};

const handleKeydown = (e) => {
  if (e.key === 'Escape') {
    e.preventDefault();
    close();
    return;
  }
  if (e.key !== 'Tab' || !dialogRef.value) return;
  const focusables = Array.from(dialogRef.value.querySelectorAll('button:not([disabled])'));
  if (!focusables.length) return;
  const first = focusables[0];
  const last = focusables[focusables.length - 1];
  if (e.shiftKey && document.activeElement === first) {
    e.preventDefault();
    last.focus();
  } else if (!e.shiftKey && document.activeElement === last) {
    e.preventDefault();
    first.focus();
  }
};

watch(() => props.modelValue, async (open) => {
  if (open) {
    previousActiveElement = document.activeElement;
    await nextTick();
    dialogRef.value?.querySelector('.close-btn')?.focus();
  } else if (previousActiveElement && typeof previousActiveElement.focus === 'function') {
    previousActiveElement.focus();
    previousActiveElement = null;
  }
});

const goToAccount = () => {
  close();
  router.push('/account');
};

const copyText = async (text, successMessage) => {
  try {
    await navigator.clipboard.writeText(text);
    showToast('Success', successMessage, 'success');
  } catch {
    showToast('Error', 'Failed to copy to clipboard', 'error');
  }
};
</script>

<style scoped>
.modal-overlay {
  position: fixed;
  inset: 0;
  background: rgba(0, 0, 0, 0.6);
  backdrop-filter: blur(4px);
  display: flex;
  justify-content: center;
  align-items: center;
  z-index: 5000;
}

.modal-content.large {
  max-width: 600px;
}

.modal-content {
  background: var(--bg-panel);
  border: 1px solid var(--border);
  border-radius: 16px;
  width: 90%;
  max-height: 90vh;
  overflow-y: auto;
  box-shadow: 0 25px 50px -12px rgba(0, 0, 0, 0.5);
  display: flex;
  flex-direction: column;
}

.modal-header {
  display: flex;
  justify-content: space-between;
  align-items: center;
  padding: 1.5rem;
  border-bottom: 1px solid var(--border);
}

.modal-title-group {
  display: flex;
  align-items: center;
  gap: 0.75rem;
  color: var(--text-main);
}

.modal-title-group h2 {
  margin: 0;
  font-size: 1.25rem;
  font-weight: 600;
}

.close-btn {
  background: none;
  border: none;
  color: var(--text-mute);
  font-size: 1.5rem;
  cursor: pointer;
  padding: 0.5rem;
  line-height: 1;
  transition: color 0.2s;
}

.close-btn:hover {
  color: var(--text-main);
}

.modal-body {
  padding: 1.5rem;
  display: flex;
  flex-direction: column;
  gap: 1.25rem;
}

.modal-description {
  color: var(--text-mute);
  margin: 0;
  font-size: 0.95rem;
  line-height: 1.5;
}

.mcp-section,
.pat-callout {
  background: var(--bg-subtle);
  border: 1px solid var(--border);
  border-radius: 12px;
  padding: 1.25rem;
}

h3 {
  margin: 0 0 0.75rem 0;
  font-size: 1.05rem;
  color: var(--text-main);
}

.snippet-desc {
  margin: 0 0 0.75rem 0;
  font-size: 0.9rem;
  color: var(--text-mute);
  line-height: 1.45;
}

.endpoint-display {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 0.75rem;
  background: rgba(0, 0, 0, 0.25);
  padding: 0.75rem 1rem;
  border-radius: 8px;
  border: 1px solid var(--border);
}

.endpoint-display code {
  font-family: monospace;
  font-size: 0.88rem;
  color: var(--text-main);
  word-break: break-all;
}

.code-block-wrapper {
  position: relative;
  background: rgba(0, 0, 0, 0.4);
  border-radius: 8px;
  border: 1px solid var(--border);
  overflow: hidden;
}

.code-block-wrapper pre {
  margin: 0;
  padding: 1rem;
  overflow-x: auto;
}

.code-block-wrapper code {
  font-family: monospace;
  font-size: 0.85rem;
  color: var(--text-main);
  white-space: pre;
}

.copy-btn {
  background: none;
  border: none;
  color: #10b981;
  cursor: pointer;
  padding: 0.25rem;
  display: flex;
  align-items: center;
  justify-content: center;
  transition: opacity 0.2s;
}

.copy-btn:hover {
  opacity: 0.75;
}

.snippet-copy {
  position: absolute;
  top: 0.5rem;
  right: 0.5rem;
  background: var(--bg-panel);
  border: 1px solid var(--border);
  border-radius: 4px;
  padding: 0.4rem;
  color: var(--text-main);
}

.snippet-copy:hover {
  background: var(--bg-subtle);
  color: #10b981;
}

.pat-callout {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 1rem;
  flex-wrap: wrap;
}

.pat-callout-copy {
  flex: 1;
  min-width: 220px;
}

.pat-callout-copy .snippet-desc {
  margin-bottom: 0;
}

.btn {
  padding: 0.7rem 1.25rem;
  border-radius: 8px;
  font-weight: 600;
  cursor: pointer;
  border: none;
  transition: all 0.2s;
  white-space: nowrap;
}

.btn-primary {
  background: var(--accent);
  color: white;
}

.btn-primary:hover {
  opacity: 0.9;
}
</style>
