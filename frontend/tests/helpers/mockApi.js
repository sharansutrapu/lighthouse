// Route-table fetch mock for component tests.
//
//   const api = mockApi({
//     'GET /api/containers': { body: [] },
//     'POST /api/stacks': (req) => ({ status: 201, body: { id: 1, name: req.json.name } }),
//     'GET /api/user/me': { status: 401, body: { error: 'nope' } },
//     'GET /api/slow': { delayMs: 20, body: {} },   // timers are coarse on Windows: prefer a gate (below)
//     'GET /api/held': async () => { await gate.promise; return { body: {} }; },   // test calls release() when ready
//     'GET /api/boom': { networkError: true },
//   });
//   ... mount and interact ...
//   api.calls            every request: { method, path, query, headers, body, json }
//   api.callsTo('POST', '/api/stacks')
//   api.restore()
//
// Keys may use ':param' segments and a trailing '*'. Unmatched requests answer 404
// with { error: 'not mocked' } and are listed in api.unmatched so tests can fail on them.
export function mockApi(routes = {}) {
  const original = globalThis.fetch;
  const table = Object.entries(routes).map(([key, value]) => {
    const [method, pattern] = key.split(/\s+/, 2);
    const source = pattern
      .split('/')
      .map((part) => (part.startsWith(':') ? '[^/]+' : part === '*' ? '.*' : part.replace(/[.+?^${}()|[\]\\]/g, '\\$&')))
      .join('/');
    return { method: method.toUpperCase(), regex: new RegExp(`^${source}$`), value };
  });
  const calls = [];
  const unmatched = [];

  globalThis.fetch = async (input, init = {}) => {
    const request = typeof input === 'string' || input instanceof URL ? null : input;
    const url = new URL(request ? request.url : String(input), 'http://localhost:8000');
    const method = (init.method || request?.method || 'GET').toUpperCase();
    const headers = new Headers(request?.headers);
    new Headers(init.headers || {}).forEach((v, k) => headers.set(k, v));
    let body = init.body ?? (request ? await request.clone().text() : undefined);
    let json;
    if (typeof body === 'string' && body) {
      try {
        json = JSON.parse(body);
      } catch {
        json = undefined;
      }
    }
    if (body instanceof FormData || body instanceof URLSearchParams) body = Object.fromEntries(body.entries());
    const record = { method, path: url.pathname, query: Object.fromEntries(url.searchParams), headers: Object.fromEntries(headers), body, json };
    calls.push(record);

    const hit = table.find((r) => r.method === method && r.regex.test(url.pathname));
    if (!hit) {
      unmatched.push(`${method} ${url.pathname}`);
      return new Response(JSON.stringify({ error: 'not mocked' }), { status: 404, headers: { 'Content-Type': 'application/json' } });
    }
    const spec = typeof hit.value === 'function' ? await hit.value(record) : hit.value;
    if (spec?.networkError) throw new TypeError('Failed to fetch');
    if (spec?.delayMs) await new Promise((resolve) => setTimeout(resolve, spec.delayMs));
    const status = spec?.status ?? 200;
    const raw = spec?.text !== undefined ? spec.text : JSON.stringify(spec?.body ?? {});
    const noBody = status === 204 || status === 205 || status === 304;
    return new Response(noBody ? null : raw, {
      status,
      headers: { 'Content-Type': spec?.text !== undefined ? 'text/plain' : 'application/json', ...(spec?.headers || {}) },
    });
  };

  return {
    calls,
    unmatched,
    callsTo: (method, path) => calls.filter((c) => c.method === method.toUpperCase() && c.path === path),
    restore() {
      globalThis.fetch = original;
    },
  };
}

// flush lets pending promises and Vue's scheduler settle.
export async function flush(times = 5) {
  for (let i = 0; i < times; i += 1) {
    await new Promise((resolve) => setTimeout(resolve, 0));
  }
}
