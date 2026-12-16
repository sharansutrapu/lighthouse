import { createApp } from 'vue';
import './style.css';
import App from './App.vue';
import router from './router';
import { sharedState } from './utils/sharedState';
import { secureStorage } from './utils/storage';
import { setSessionLostHandler } from './utils/authRefresh';

// Application entry point: wires the session-lost handler (used by apiFetch
// once the refresh token has been refused), patches the global fetch() once to
// react to a deactivated account and to forced MFA enrolment, then mounts the app.

// forceLogout clears the stored session and sends the user back to /login.
const forceLogout = () => {
  secureStorage.removeItem('token');
  secureStorage.removeItem('refresh_token');
  secureStorage.removeItem('user');
  sharedState.currentUser = null;
  sharedState.showPasswordModal = false;
  sharedState.forcePasswordChange = false;

  if (router.currentRoute.value.path !== '/login') {
    router.replace('/login').catch(() => {});
  }
};

// Expired or invalid sessions are handled in apiFetch: it refreshes the token
// pair once and retries, and only calls this when the session is really over.
setSessionLostHandler(forceLogout);

// requireMfaEnrolment sends an administrator whose account policy demands MFA to
// the page where it is set up.
const requireMfaEnrolment = () => {
  if (router.currentRoute.value.path !== '/account') {
    router.replace({ path: '/account', query: { enrol: 'mfa' } }).catch(() => {});
  }
};

// Monkey-patch window.fetch exactly once so every API call in the app
// (regardless of which component made it) reacts to a 403 flagged
// ACCOUNT_DEACTIVATED (sign out) or FORCE_MFA_ENROLMENT (go and enrol),
// without every call site needing its own error-handling boilerplate.
if (!window.__lighthouseFetchPatched) {
  const originalFetch = window.fetch.bind(window);

  window.fetch = async (...args) => {
    const response = await originalFetch(...args);

    if (response?.status === 403) {
      try {
        const contentType = response.headers.get('content-type') || '';
        if (contentType.includes('application/json')) {
          const payload = await response.clone().json();
          if (payload?.code === 'ACCOUNT_DEACTIVATED') {
            forceLogout();
          } else if (payload?.code === 'FORCE_MFA_ENROLMENT') {
            requireMfaEnrolment();
          }
        }
      } catch {
        // Ignore malformed responses and leave normal error handling intact.
      }
    }

    return response;
  };

  window.__lighthouseFetchPatched = true;
}

const app = createApp(App);
app.use(router);
app.mount('#app');
