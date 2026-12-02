/**
 * PromptSafe - service worker (background.js) tests:
 * fail-closed behaviour (HTTP errors, network error, bad JSON, timeout), request headers,
 * request/response schema, audit log body, and message sender validation. Also the manifest.
 * Run: node extension/tests/edge-cases.test.js
 */

const assert = require('assert');
const { read, createRunner, loadBackground, okJson } = require('./harness');

const { section, test, done } = createRunner('Service worker suite');

const BACKEND_BLOCK = {
  blocked: true,
  risk_score: 0.95,
  violations: [{ type: 'TCKN', value_masked: '123*****901', confidence: 'HIGH', context_keywords: ['tc', 'kimlik'] }],
  redacted_prompt: 'Kullanıcı [GİZLİ_TCKN] nolu müşteri.'
};
const check = { type: 'CHECK_PROMPT', prompt: 'Hassas veri', site: 'chatgpt.com' };

function assertFailClosed(res) {
  assert.strictEqual(res.success, false);
  assert.strictEqual(res.data.action, 'BLOCK');
  assert.strictEqual(res.data.blocked, true);
  assert.strictEqual(res.data.reason, 'SERVICE_UNAVAILABLE');
  assert.strictEqual(res.data.risk_score, 1.0);
  assert.ok(res.data.violations.some((v) => v.type === 'SERVICE_UNAVAILABLE'));
  assert.ok(res.data.error.includes('Fail-closed'));
}

// A fetch that never answers on its own, only rejects when its AbortSignal fires.
const hangingFetch = (opts) => new Promise((_, reject) => {
  opts.signal.addEventListener('abort', () => reject(new Error('aborted')));
});

(async () => {
  section('Fail-closed');

  for (const status of [500, 502, 503, 504]) {
    await test(`HTTP ${status} blocks the prompt`, async () => {
      const bg = loadBackground(async () => ({ ok: false, status, statusText: 'error' }));
      assertFailClosed(await bg.send(check));
    });
  }

  await test('Network error (connection refused) blocks the prompt', async () => {
    const bg = loadBackground(async () => { throw new TypeError('Failed to fetch'); });
    assertFailClosed(await bg.send(check));
  });

  await test('200 OK with a non-JSON body blocks the prompt', async () => {
    const bg = loadBackground(async () => ({
      ok: true,
      status: 200,
      json: async () => { throw new SyntaxError('Unexpected token <'); }
    }));
    assertFailClosed(await bg.send(check));
  });

  await test('Timeout: a hanging backend is aborted after 5 s and blocks the prompt', async () => {
    let timer = null;
    const timers = { setTimeout: (fn, ms) => { timer = { fn, ms }; return 1; }, clearTimeout: () => {} };
    const bg = loadBackground((url, opts) => hangingFetch(opts), { timers });
    const pending = bg.send(check);
    assert.strictEqual(timer.ms, 5000, 'Timeout must be 5000 ms');
    timer.fn(); // 5 seconds pass
    assertFailClosed(await pending);
  });

  await test('Timeout also applies to /api/log (reported as failure)', async () => {
    let timer = null;
    const timers = { setTimeout: (fn, ms) => { timer = { fn, ms }; return 1; }, clearTimeout: () => {} };
    const bg = loadBackground((url, opts) => hangingFetch(opts), { timers });
    const pending = bg.send({ type: 'LOG_INCIDENT', data: { site: 'claude.ai', action: 'JUSTIFIED' } });
    assert.strictEqual(timer.ms, 5000);
    timer.fn();
    assert.strictEqual((await pending).success, false);
  });

  section('Rejected by the backend (not offline)');

  for (const status of [413, 422]) {
    await test(`HTTP ${status} is reported as REJECTED, not as a backend outage, and still blocks`, async () => {
      const bg = loadBackground(async () => ({ ok: false, status, statusText: 'rejected' }));
      const res = await bg.send(check);
      assert.strictEqual(res.success, false);
      assert.strictEqual(res.data.action, 'BLOCK');
      assert.strictEqual(res.data.blocked, true);
      assert.strictEqual(res.data.reason, 'REJECTED');
      assert.ok(!res.data.violations.some((v) => v.type === 'SERVICE_UNAVAILABLE'));
      assert.ok(!res.data.violations.some((v) => v.value_masked === 'Backend Offline'));
    });
  }

  section('Requests to the backend');

  await test('CHECK_PROMPT request: URL, method, client header, JSON schema', async () => {
    let seen;
    const bg = loadBackground(async (url, opts) => {
      seen = { url, opts };
      return { ok: true, status: 200, json: async () => BACKEND_BLOCK };
    });
    const res = await bg.send({ ...check, prompt: 'Kullanıcı 12345678901', timestamp: new Date().toISOString() }, { id: 'ext-id', tab: { url: 'https://chatgpt.com/' } });
    assert.strictEqual(seen.url, 'http://127.0.0.1:8000/api/analyze');
    assert.strictEqual(seen.opts.method, 'POST');
    assert.strictEqual(seen.opts.headers['Content-Type'], 'application/json');
    assert.strictEqual(seen.opts.headers['X-PromptSafe-Client'], 'extension');
    const body = JSON.parse(seen.opts.body);
    assert.strictEqual(body.prompt, 'Kullanıcı 12345678901');
    assert.strictEqual(typeof body.site, 'string');
    assert.strictEqual(typeof body.timestamp, 'string');
    assert.strictEqual(res.success, true);
    assert.strictEqual(res.data.action, 'BLOCK');
    assert.strictEqual(res.data.risk_score, 0.95);
    assert.strictEqual(res.data.violations[0].value_masked, '123*****901');
    assert.strictEqual(res.data.redacted_prompt, BACKEND_BLOCK.redacted_prompt);
  });

  await test('CHECK_PROMPT: clean prompt maps to ALLOW', async () => {
    const bg = loadBackground(okJson({ blocked: false, risk_score: 0, violations: [], redacted_prompt: null }));
    const res = await bg.send(check);
    assert.strictEqual(res.success, true);
    assert.strictEqual(res.data.action, 'ALLOW');
    assert.strictEqual(res.data.blocked, false);
  });

  await test('CHECK_PROMPT: missing or invalid `blocked` fails closed to BLOCK', async () => {
    for (const body of [{ risk_score: 0, violations: [] }, { blocked: null }, { blocked: 'no' }, {}]) {
      const res = await loadBackground(okJson(body)).send(check);
      assert.strictEqual(res.data.action, 'BLOCK', JSON.stringify(body));
      assert.strictEqual(res.data.blocked, true);
    }
  });

  await test('LOG_INCIDENT: client header, all four actions, no original_prompt in the body', async () => {
    for (const action of ['BLOCKED', 'REDACTED', 'JUSTIFIED', 'CANCELLED']) {
      let seen;
      const bg = loadBackground(async (url, opts) => {
        seen = { url, opts, body: JSON.parse(opts.body) };
        return { ok: true, status: 200, json: async () => ({ status: 'ok', incident_id: 42 }) };
      });
      const res = await bg.send({
        type: 'LOG_INCIDENT',
        data: {
          site: 'claude.ai',
          original_prompt: 'My API key is sk-proj-SECRET', // must never be forwarded
          violations: [{ type: 'API_KEY', value_masked: 'sk-proj-****', confidence: 'HIGH', context_keywords: ['key'], raw: 'sk-proj-SECRET' }],
          risk_score: 1.0,
          action,
          justification: action === 'JUSTIFIED' ? 'Proje gereği acil API testi' : null,
          redacted_prompt: action === 'REDACTED' ? 'My API key is [GİZLİ_ANAHTAR]' : null,
          timestamp: new Date().toISOString()
        }
      });
      assert.strictEqual(res.success, true);
      assert.strictEqual(res.data.incident_id, 42);
      assert.strictEqual(seen.url, 'http://127.0.0.1:8000/api/log');
      assert.strictEqual(seen.opts.headers['X-PromptSafe-Client'], 'extension');
      assert.deepStrictEqual(
        Object.keys(seen.body).sort(),
        ['action', 'justification', 'redacted_prompt', 'risk_score', 'site', 'timestamp', 'violations']
      );
      assert.strictEqual(seen.body.action, action);
      assert.strictEqual(seen.body.justification, action === 'JUSTIFIED' ? 'Proje gereği acil API testi' : null);
      assert.strictEqual(seen.body.redacted_prompt, action === 'REDACTED' ? 'My API key is [GİZLİ_ANAHTAR]' : null);
      assert.deepStrictEqual(Object.keys(seen.body.violations[0]).sort(), ['confidence', 'context_keywords', 'type', 'value_masked']);
      assert.ok(!seen.opts.body.includes('SECRET'), 'No raw secret may reach the backend');
    }
  });

  await test('LOG_INCIDENT: backend failure is reported as success=false', async () => {
    const bg = loadBackground(async () => ({ ok: false, status: 500, statusText: 'error' }));
    const res = await bg.send({ type: 'LOG_INCIDENT', data: { site: 'claude.ai', action: 'REDACTED' } });
    assert.strictEqual(res.success, false);
  });

  section('Message sender and type validation');

  for (const [label, sender] of [['another extension', { id: 'other-ext' }], ['no sender id', {}]]) {
    await test(`Messages from ${label} are rejected without touching the backend`, async () => {
      let fetched = 0;
      const bg = loadBackground(async () => { fetched++; return { ok: true, json: async () => ({}) }; });
      const answer = await bg.send(check, sender);
      assert.strictEqual(answer.success, false);
      assert.strictEqual(fetched, 0);
    });
  }

  await test('Unknown message types (incl. prototype names) are rejected', async () => {
    let fetched = 0;
    const bg = loadBackground(async () => { fetched++; return { ok: true, json: async () => ({}) }; });
    for (const type of ['GET_POLICIES', 'HEALTH_CHECK', 'constructor', '__proto__', 'toString', undefined]) {
      const answer = await bg.send({ type });
      assert.strictEqual(answer.success, false, `type ${type} must be rejected`);
    }
    assert.strictEqual(fetched, 0);
  });

  section('Manifest');

  await test('Manifest: MV3, no unneeded permissions, host permissions cover sites and backend', () => {
    const manifest = JSON.parse(read('manifest.json'));
    assert.strictEqual(manifest.manifest_version, 3);
    assert.ok(!(manifest.permissions || []).includes('activeTab'), 'activeTab is not needed');
    assert.deepStrictEqual(manifest.permissions || [], [], 'no API permissions are used');
    for (const h of [
      'https://chatgpt.com/*',
      'https://chat.openai.com/*',
      'https://claude.ai/*',
      'https://gemini.google.com/*',
      'http://localhost:8000/*',
      'http://127.0.0.1:8000/*'
    ]) {
      assert.ok(manifest.host_permissions.includes(h), `Missing ${h}`);
    }
  });

  done();
})();
