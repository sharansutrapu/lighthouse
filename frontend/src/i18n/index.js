import en from './en.json' with { type: 'json' };

const catalogues = {
  en,
};

let activeLocale = 'en';

export function setLocale(locale) {
  if (locale && catalogues[locale]) {
    activeLocale = locale;
  }
}

export function getLocale() {
  return activeLocale;
}

export function registerLocale(locale, messages) {
  if (!locale || !messages || typeof messages !== 'object') return;
  catalogues[locale] = messages;
}

function lookupPath(obj, path) {
  const parts = String(path || '').split('.');
  let cur = obj;
  for (const part of parts) {
    if (cur == null || typeof cur !== 'object' || !(part in cur)) {
      return undefined;
    }
    cur = cur[part];
  }
  return typeof cur === 'string' ? cur : undefined;
}

export function t(key, params = {}) {
  const raw =
    lookupPath(catalogues[activeLocale], key) ??
    lookupPath(catalogues.en, key) ??
    String(key);

  if (!params || typeof params !== 'object') return raw;
  return raw.replace(/\{([a-zA-Z0-9_]+)\}/g, (match, name) => {
    return Object.prototype.hasOwnProperty.call(params, name)
      ? String(params[name])
      : match;
  });
}
