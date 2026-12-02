/**
 * PromptSafe - adversarial content script tests:
 * 1. Boundary prompts (100 KB, unicode / script injection in the redacted text)
 * 2. Double submission and attempts while a check or modal is open
 * 3. Our own synthetic send must not open a window for unchecked user events
 * 4. Capture-phase precedence over host page handlers
 * Run: node extension/tests/adversarial.test.js
 */

const assert = require('assert');
const { sleep, settle, createRunner, openSite, typeText, deferred } = require('./harness');

const { section, test, done } = createRunner('Adversarial suite');

const BLOCK = {
  success: true,
  data: {
    blocked: true,
    risk_score: 0.9,
    violations: [{ type: 'TCKN', value_masked: '1234****901' }],
    redacted_prompt: 'Gizli [GİZLİ_TCKN]'
  }
};
const ALLOW = { success: true, data: { blocked: false, risk_score: 0, violations: [] } };
const LOGGED = { success: true, data: { incident_id: 1 } };

(async () => {
  section('Boundary inputs');

  await test('100,000 character prompt is analyzed whole, without stack overflow', async () => {
    const huge = 'A'.repeat(49993) + ' 12345678901 ' + 'B'.repeat(49994);
    assert.strictEqual(huge.length, 100000, 'fixture must sit exactly at the limit');
    const p = openSite('chatgpt', { CHECK_PROMPT: () => BLOCK }, huge);
    const ev = p.key(p.editor);
    await settle();
    assert.strictEqual(ev.defaultPrevented, true);
    assert.strictEqual(p.ofType('CHECK_PROMPT')[0].prompt.length, huge.length);
    assert.ok(p.modal());
  });

  await test('Unicode, RTL and script tags survive redaction, escaped in the editor HTML', async () => {
    const redacted = '🔒 Şifreli Veri: [GİZLİ_TCKN] — مرحبا بالعالم — 測試中文 — <script>alert("XSS")</script>';
    const p = openSite('claude', { CHECK_PROMPT: () => ({ ...BLOCK, data: { ...BLOCK.data, redacted_prompt: redacted } }), LOG_INCIDENT: () => LOGGED });
    p.key(p.editor);
    await settle();
    p.modal().getElementById('pgrd-btn-mask').onclick();
    await sleep(150);
    const html = p.editor.innerHTML;
    assert.ok(html.includes('🔒 Şifreli Veri: [GİZLİ_TCKN]'));
    assert.ok(html.includes('مرحبا بالعالم'));
    assert.ok(html.includes('&lt;script&gt;alert(&quot;XSS&quot;)&lt;/script&gt;'));
    assert.ok(!html.includes('<script>'));
    assert.strictEqual(p.pageClicks.length, 1, 'the verified redacted text was sent');
  });

  section('Double submission');

  await test('Enter + click while a check is running: one analysis, both events held back', async () => {
    const reply = deferred();
    const p = openSite('chatgpt', { CHECK_PROMPT: () => reply.promise });
    const enter = p.key(p.editor);
    const click = p.click(p.send);
    assert.strictEqual(enter.defaultPrevented, true);
    assert.strictEqual(click.defaultPrevented, true);
    assert.strictEqual(click.immediatePropagationStopped, true);
    await settle();
    assert.strictEqual(p.ofType('CHECK_PROMPT').length, 1);
    reply.resolve(ALLOW);
    await settle();
    assert.strictEqual(p.pageClicks.length, 1, 'sent once');
  });

  await test('While the modal is open, Enter and clicks on the page do nothing', async () => {
    const p = openSite('gemini', { CHECK_PROMPT: () => BLOCK, LOG_INCIDENT: () => LOGGED });
    p.key(p.editor);
    await settle();
    assert.strictEqual(p.key(p.editor).defaultPrevented, true);
    assert.strictEqual(p.click(p.send).defaultPrevented, true);
    await settle();
    assert.strictEqual(p.ofType('CHECK_PROMPT').length, 1);
    assert.strictEqual(p.pageClicks.length, 0);
    assert.ok(p.modal());
  });

  section('Synthetic send');

  await test('A user click right after our own send is still checked (no bypass window)', async () => {
    const p = openSite('chatgpt', { CHECK_PROMPT: (m) => (m.prompt.includes('4929') ? BLOCK : ALLOW) });
    p.key(p.editor);
    await settle();
    assert.strictEqual(p.pageClicks.length, 1, 'clean prompt was sent');

    typeText(p.editor, 'next message with card 4929123456789012');
    const click = p.click(p.send); // immediately, well inside the old 250 ms window
    assert.strictEqual(click.defaultPrevented, true);
    assert.strictEqual(p.pageClicks.length, 1, 'the second click never reached the page');
    await settle();
    assert.strictEqual(p.ofType('CHECK_PROMPT').length, 2);
    assert.ok(p.modal());
  });

  await test('Disabled send button: our synthetic Enter reaches the page and is not re-intercepted', async () => {
    const p = openSite('claude', { CHECK_PROMPT: () => ALLOW });
    p.send.disabled = true;
    const pageKeys = [];
    p.editor.addEventListener('keydown', (e) => pageKeys.push(e));
    p.key(p.editor);
    await settle();
    assert.strictEqual(p.ofType('CHECK_PROMPT').length, 1, 'analyzed once, not in a loop');
    assert.strictEqual(pageKeys.length, 1, 'the page got exactly the synthetic Enter');
  });

  section('Capture phase');

  await test('The host page handler is never reached by the held-back Enter', async () => {
    const p = openSite('chatgpt', { CHECK_PROMPT: () => BLOCK });
    let reached = false;
    p.editor.addEventListener('keydown', () => { reached = true; });
    const ev = p.key(p.editor);
    assert.strictEqual(ev.defaultPrevented, true);
    assert.strictEqual(ev.immediatePropagationStopped, true);
    assert.strictEqual(reached, false);
  });

  done();
})();
