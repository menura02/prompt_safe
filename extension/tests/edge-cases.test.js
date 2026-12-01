/**
 * PromptSafe - edge-case tests for the service worker broker:
 * fail-closed behaviour (HTTP 5xx, network error, non-JSON body),
 * request/response schema between extension and backend, manifest host permissions.
 * Run: node extension/tests/edge-cases.test.js
 */

const fs = require('fs');
const path = require('path');
const vm = require('vm');
const assert = require('assert');

const manifestPath = path.resolve(__dirname, '..', 'manifest.json');
const backgroundCode = fs.readFileSync(path.resolve(__dirname, '..', 'background.js'), 'utf8');

let passed = 0;
let failed = 0;

async function test(name, fn) {
  try {
    await fn();
    console.log(`  [PASS] ${name}`);
    passed++;
  } catch (err) {
    console.error(`  [FAIL] ${name}:`, err.message);
    failed++;
  }
}

// Runs background.js in a sandbox and returns its onMessage listener.
function loadBackground(fetchImpl) {
  const listeners = [];
  const store = {};
  const context = {
    console,
    URL,
    Date,
    JSON,
    fetch: fetchImpl,
    chrome: {
      runtime: {
        onInstalled: { addListener: () => {} },
        onStartup: { addListener: () => {} },
        onMessage: { addListener: (fn) => listeners.push(fn) }
      },
      storage: {
        local: {
          get: async (k) => (typeof k === 'string' ? { [k]: store[k] } : store),
          set: async (v) => Object.assign(store, v)
        }
      }
    }
  };
  vm.createContext(context);
  vm.runInContext(backgroundCode, context);
  return listeners[0];
}

const send = (handler, msg, sender = {}) => new Promise((resolve) => handler(msg, sender, resolve));

(async () => {
  console.log('--- Service worker fail-closed ---');

  await test('HTTP 500 blocks the prompt', async () => {
    const handler = loadBackground(async () => ({ ok: false, status: 500, statusText: 'Internal Server Error' }));
    const res = await send(handler, { type: 'CHECK_PROMPT', prompt: 'Deneme prompt' });
    assert.strictEqual(res.success, false);
    assert.strictEqual(res.data.action, 'BLOCK');
    assert.strictEqual(res.data.blocked, true);
    assert.strictEqual(res.data.reason, 'SERVICE_UNAVAILABLE');
    assert.strictEqual(res.data.risk_score, 1.0);
    assert.ok(res.data.violations.some((v) => v.type === 'SERVICE_UNAVAILABLE'));
    assert.ok(res.data.error.includes('Fail-closed'));
  });

  await test('HTTP 502/503/504 block the prompt', async () => {
    for (const status of [502, 503, 504]) {
      const handler = loadBackground(async () => ({ ok: false, status, statusText: 'Bad Gateway' }));
      const res = await send(handler, { type: 'CHECK_PROMPT', prompt: 'Sensitive info' });
      assert.strictEqual(res.success, false);
      assert.strictEqual(res.data.action, 'BLOCK');
      assert.strictEqual(res.data.blocked, true);
    }
  });

  await test('Network error (connection refused) blocks the prompt', async () => {
    const handler = loadBackground(async () => {
      throw new TypeError('Failed to fetch: net::ERR_CONNECTION_REFUSED');
    });
    const res = await send(handler, { type: 'CHECK_PROMPT', prompt: 'Hassas veri' });
    assert.strictEqual(res.success, false);
    assert.strictEqual(res.data.blocked, true);
    assert.strictEqual(res.data.reason, 'SERVICE_UNAVAILABLE');
  });

  await test('200 OK with a non-JSON body blocks the prompt', async () => {
    const handler = loadBackground(async () => ({
      ok: true,
      status: 200,
      json: async () => {
        throw new SyntaxError('Unexpected token < in JSON at position 0');
      }
    }));
    const res = await send(handler, { type: 'CHECK_PROMPT', prompt: 'Hassas veri' });
    assert.strictEqual(res.success, false);
    assert.strictEqual(res.data.action, 'BLOCK');
    assert.strictEqual(res.data.blocked, true);
  });

  console.log('\n--- Schema between layers ---');

  await test('CHECK_PROMPT request and response schema match the backend', async () => {
    const backendResponse = {
      blocked: true,
      risk_score: 0.95,
      violations: [{ type: 'TCKN', value_masked: '123*****901', confidence: 'HIGH', context_keywords: ['tc', 'kimlik'] }],
      redacted_prompt: 'Kullanıcı [GİZLİ_TCKN] nolu müşteri.'
    };
    const handler = loadBackground(async (url, opts) => {
      assert.strictEqual(url, 'http://localhost:8000/api/analyze');
      assert.strictEqual(opts.method, 'POST');
      assert.strictEqual(opts.headers['Content-Type'], 'application/json');
      const body = JSON.parse(opts.body);
      assert.strictEqual(typeof body.prompt, 'string');
      assert.strictEqual(typeof body.site, 'string');
      assert.strictEqual(typeof body.timestamp, 'string');
      return { ok: true, status: 200, json: async () => backendResponse };
    });
    const res = await send(
      handler,
      { type: 'CHECK_PROMPT', prompt: 'Kullanıcı 12345678901 nolu müşteri.', site: 'chatgpt.com', timestamp: new Date().toISOString() },
      { tab: { url: 'https://chatgpt.com/' } }
    );
    assert.strictEqual(res.success, true);
    assert.strictEqual(res.data.action, 'BLOCK');
    assert.strictEqual(res.data.risk_score, 0.95);
    assert.strictEqual(res.data.violations[0].value_masked, '123*****901');
    assert.strictEqual(res.data.redacted_prompt, backendResponse.redacted_prompt);
  });

  await test('LOG_INCIDENT payload is forwarded for all four action types', async () => {
    for (const action of ['BLOCKED', 'REDACTED', 'JUSTIFIED', 'CANCELLED']) {
      let captured = null;
      const handler = loadBackground(async (url, opts) => {
        assert.strictEqual(url, 'http://localhost:8000/api/log');
        assert.strictEqual(opts.method, 'POST');
        captured = JSON.parse(opts.body);
        return { ok: true, status: 200, json: async () => ({ status: 'ok', incident_id: 42 }) };
      });
      const incident = {
        site: 'claude.ai',
        original_prompt: 'My API key is sk-proj-123456789012345678901234567890123456789012345678',
        violations: [{ type: 'API_KEY', value_masked: 'sk-proj-****************', confidence: 'HIGH' }],
        risk_score: 1.0,
        action,
        justification: action === 'JUSTIFIED' ? 'Proje gereği acil API testi için paylaşıldı.' : null,
        redacted_prompt: action === 'REDACTED' ? 'My API key is [GİZLİ_ANAHTAR]' : null,
        timestamp: new Date().toISOString()
      };
      const res = await send(handler, { type: 'LOG_INCIDENT', data: incident });
      assert.strictEqual(res.success, true);
      assert.strictEqual(res.data.incident_id, 42);
      assert.strictEqual(captured.site, 'claude.ai');
      assert.strictEqual(captured.action, action);
      assert.strictEqual(captured.risk_score, 1.0);
      assert.strictEqual(captured.justification, incident.justification);
      assert.strictEqual(captured.redacted_prompt, incident.redacted_prompt);
      assert.strictEqual(typeof captured.timestamp, 'string');
    }
  });

  console.log('\n--- Manifest ---');

  await test('Host permissions cover the GenAI sites and the local backend', () => {
    const hosts = JSON.parse(fs.readFileSync(manifestPath, 'utf8')).host_permissions;
    for (const h of [
      'https://chatgpt.com/*',
      'https://chat.openai.com/*',
      'https://claude.ai/*',
      'https://gemini.google.com/*',
      'http://localhost:8000/*',
      'http://127.0.0.1:8000/*'
    ]) {
      assert.ok(hosts.includes(h), `Missing ${h}`);
    }
  });

  console.log(`\n=== Edge-case Suite Completed: ${passed} Passed, ${failed} Failed ===`);
  if (failed > 0) process.exit(1);
})();
