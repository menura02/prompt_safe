/**
 * PromptSafe - content script tests: site adapters and selectors, the modal actions
 * (Redact & Send, Justify & Send, Cancel), XSS escaping, audit-log-before-send,
 * and the check-then-send race (the text must not change between analysis and send).
 * Run: node extension/tests/content.test.js
 */

const assert = require('assert');
const vm = require('vm');
const { read, sleep, settle, createRunner, loadContent, openSite, typeText, deferred } = require('./harness');

const { section, test, done } = createRunner('Content script suite');

const BLOCK = {
  success: true,
  data: {
    blocked: true,
    risk_score: 0.9,
    violations: [{ type: 'TCKN', value_masked: '1234****901', confidence: 'HIGH', context_keywords: ['tc'] }],
    redacted_prompt: 'Gizli [GİZLİ_TCKN]'
  }
};
const ALLOW = { success: true, data: { blocked: false, risk_score: 0, violations: [] } };
const LOGGED = { success: true, data: { incident_id: 1 } };
const handlers = (analysis, log = LOGGED) => ({ CHECK_PROMPT: () => analysis, LOG_INCIDENT: () => log });

const JUSTIFICATION = 'Approved for Q3 tax audit analysis';

// Opens the justification box, types a reason and confirms.
function justify(page, reason = JUSTIFICATION) {
  const m = page.modal();
  const button = m.getElementById('pgrd-btn-justify');
  button.onclick(); // opens the box
  m.getElementById('pgrd-justification-text').value = reason;
  button.onclick(); // confirms
}

(async () => {
  section('Files');

  await test('background.js and content.js compile; styles.css has the modal classes', () => {
    new vm.Script(read('background.js'));
    new vm.Script(read('content.js'));
    const css = read('styles.css');
    for (const c of [':host', '.pgrd-overlay', '.pgrd-modal', '.pgrd-btn-mask', '.pgrd-btn-justify', '.pgrd-offline-banner', '.pgrd-error-msg']) {
      assert.ok(css.includes(c), `styles.css must include ${c}`);
    }
  });

  await test('Old [PromptGuard] log prefix is gone', () => {
    assert.ok(!read('content.js').includes('PromptGuard') && !read('background.js').includes('PromptGuard'));
  });

  section('Interception and site adapters');

  await test('ChatGPT: Enter in #prompt-textarea is held back and analyzed', async () => {
    const p = openSite('chatgpt', handlers(BLOCK), 'ChatGPT Prompt text');
    const ev = p.key(p.editor);
    assert.strictEqual(ev.defaultPrevented, true);
    assert.strictEqual(ev.immediatePropagationStopped, true);
    await settle();
    assert.strictEqual(p.ofType('CHECK_PROMPT').length, 1);
    assert.strictEqual(p.ofType('CHECK_PROMPT')[0].prompt, 'ChatGPT Prompt text');
    assert.ok(p.modal(), 'modal shown for a blocked prompt');
  });

  await test('ChatGPT: Redact & Send writes the text through the native textarea setter', async () => {
    const p = openSite('chatgpt', handlers(BLOCK));
    p.key(p.editor);
    await settle();
    p.modal().getElementById('pgrd-btn-mask').onclick();
    await sleep(150);
    assert.strictEqual(p.editor.value, 'Gizli [GİZLİ_TCKN]');
    assert.strictEqual(p.pageClicks.length, 1);
  });

  await test('Claude: ProseMirror gets one <p> per redacted line, then the composer button is clicked', async () => {
    const redacted = 'Redacted Line 1\nRedacted Line 2';
    const p = openSite('claude', handlers({ ...BLOCK, data: { ...BLOCK.data, redacted_prompt: redacted } }));
    p.key(p.editor);
    await settle();
    p.modal().getElementById('pgrd-btn-mask').onclick();
    await sleep(150);
    assert.ok(p.editor.innerHTML.includes('<p>Redacted Line 1</p>'));
    assert.ok(p.editor.innerHTML.includes('<p>Redacted Line 2</p>'));
    const log = p.ofType('LOG_INCIDENT')[0].data;
    assert.strictEqual(log.action, 'REDACTED');
    assert.strictEqual(log.site, 'claude.ai');
    assert.strictEqual(p.pageClicks.length, 1);
  });

  await test('Gemini: .ql-editor is found and a click on the send button is intercepted', async () => {
    const p = openSite('gemini', handlers(BLOCK), 'Gemini secret prompt');
    const ev = p.click(p.send);
    assert.strictEqual(ev.defaultPrevented, true);
    await settle();
    assert.strictEqual(p.ofType('CHECK_PROMPT')[0].prompt, 'Gemini secret prompt');
    assert.strictEqual(p.pageClicks.length, 0, 'the page never saw the click');
  });

  await test('Shift+Enter, IME composition and empty prompts are not analyzed', async () => {
    const p = openSite('chatgpt', handlers(BLOCK));
    assert.strictEqual(p.key(p.editor, { shiftKey: true }).defaultPrevented, false);
    assert.strictEqual(p.key(p.editor, { isComposing: true }).defaultPrevented, false);
    typeText(p.editor, '  \n\t ');
    p.key(p.editor);
    await settle();
    assert.strictEqual(p.sent.length, 0);
  });

  await test('Unsupported sites are left alone', async () => {
    const p = loadContent('example.com', handlers(BLOCK));
    const area = p.el('textarea', { text: 'x 12345678901' });
    assert.strictEqual(p.key(area).defaultPrevented, false);
  });

  section('Selectors');

  await test('Claude: the composer button is found despite a different label case', async () => {
    const p = openSite('claude', handlers(BLOCK)); // label is "Send Message"
    assert.strictEqual(p.click(p.send).defaultPrevented, true);
  });

  await test('Claude: sidebar buttons are never taken for the send button', async () => {
    const p = loadContent('claude.ai', handlers(BLOCK));
    const app = p.el('div');
    const sidebar = p.el('aside', { parent: app });
    const iconOnly = p.el('button', { parent: sidebar }); // sidebar toggle: just an svg
    p.el('svg', { parent: iconOnly });
    const sidebarSend = p.el('button', { attrs: { 'aria-label': 'Send message' }, parent: sidebar });
    const form = p.el('fieldset', { parent: app });
    const editor = p.el('div', { cls: 'ProseMirror', attrs: { contenteditable: 'true' }, text: 'Gizli 12345678901', parent: form });

    // composer has no send button yet: nothing outside the composer may be picked up
    assert.strictEqual(p.click(iconOnly).defaultPrevented, false);
    assert.strictEqual(p.click(p.el('svg', { parent: iconOnly })).defaultPrevented, false);

    const send = p.el('button', { attrs: { 'aria-label': 'Send message' }, parent: form });
    assert.strictEqual(p.click(iconOnly).defaultPrevented, false);
    assert.strictEqual(p.click(send).defaultPrevented, true);
    await settle();
    assert.strictEqual(p.ofType('CHECK_PROMPT')[0].prompt, 'Gizli 12345678901');
    assert.ok(editor);

    // A sidebar button that matches a send selector is held back (fail-closed since #17).
    // Fresh page: `busy` stays set while the first page's modal is open.
    const q = loadContent('claude.ai', handlers(BLOCK));
    const qSend = q.el('button', { attrs: { 'aria-label': 'Send message' }, parent: q.el('aside') });
    q.el('div', { cls: 'ProseMirror', attrs: { contenteditable: 'true' }, text: 'Gizli 12345678901', parent: q.el('fieldset') });
    assert.strictEqual(q.click(qSend).defaultPrevented, true);
    assert.ok(q.modal().innerHTML.includes('Editör tanınamadı'));
    assert.strictEqual(q.ofType('CHECK_PROMPT').length, 0);
  });

  await test('A generic contenteditable is not mistaken for the prompt editor: it is held back by the fail-closed modal, not analyzed', async () => {
    for (const [site, build] of [
      ['claude', (p) => p.el('div', { attrs: { contenteditable: 'true' }, text: 'note 12345678901' })],
      ['gemini', (p) => p.el('div', { attrs: { contenteditable: 'true' }, text: 'note 12345678901' })],
      ['chatgpt', (p) => p.el('div', { attrs: { contenteditable: 'true' }, text: 'note 12345678901' })]
    ]) {
      const p = openSite(site, handlers(BLOCK));
      const other = build(p);
      assert.strictEqual(p.key(other).defaultPrevented, true, `${site}: stray editable must be held back`);
      assert.ok(p.modal().innerHTML.includes('Editör tanınamadı'), `${site}: fail-closed modal expected`);
      assert.strictEqual(p.ofType('CHECK_PROMPT').length, 0, `${site}: stray text must not be sent to analysis`);
    }
  });

  await test('A prompt over 100,000 characters never reaches the backend and gets a "too long" modal, not the offline one', async () => {
    for (const [len, tooLong] of [[100000, false], [100001, true]]) {
      const p = openSite('chatgpt', handlers(BLOCK), 'a'.repeat(len));
      p.key(p.editor);
      await settle();
      assert.strictEqual(p.ofType('CHECK_PROMPT').length, tooLong ? 0 : 1, `length ${len}`);
      if (tooLong) {
        const html = p.modal().innerHTML;
        assert.ok(html.includes('Prompt çok uzun'), 'too-long reason expected');
        assert.ok(!html.includes('Bağlantı Hatası'), 'must not claim the backend is offline');
        assert.strictEqual(p.modal().getElementById('pgrd-btn-justify'), null);
        assert.strictEqual(p.modal().getElementById('pgrd-btn-mask'), null);
      }
    }
  });

  await test('A REJECTED reply shows its own modal text, not "backend offline", and nothing is sent', async () => {
    const rejected = { success: false, data: { blocked: true, reason: 'REJECTED', risk_score: 1.0, violations: [] } };
    const p = openSite('claude', { CHECK_PROMPT: () => rejected });
    p.key(p.editor);
    await settle();
    const html = p.modal().innerHTML;
    assert.ok(html.includes('Prompt reddedildi'), 'rejected reason expected');
    assert.ok(!html.includes('Bağlantı Hatası'));
    assert.strictEqual(p.modal().getElementById('pgrd-btn-justify'), null);
    assert.strictEqual(p.modal().getElementById('pgrd-btn-mask'), null);
    assert.strictEqual(p.pageClicks.length, 0);
  });

  section('Modal');

  await test('The modal lives in a closed shadow root (not reachable from page scripts)', async () => {
    const p = openSite('chatgpt', handlers(BLOCK));
    p.key(p.editor);
    await settle();
    const host = p.document.getElementById('pgrd-root');
    assert.ok(host);
    assert.strictEqual(host.shadowRoot, null);
    assert.strictEqual(host._mode, 'closed');
  });

  await test('XSS: violation text and redacted preview are escaped', async () => {
    const evil = {
      success: true,
      data: {
        blocked: true,
        risk_score: 0.9,
        violations: [{ type: '<img src=x onerror=alert(1)>', value_masked: '<svg onload=alert(2)>' }],
        redacted_prompt: '<script>alert(3)</script>'
      }
    };
    const p = openSite('chatgpt', handlers(evil), '<script>alert("XSS")</script>');
    p.key(p.editor);
    await settle();
    const html = p.modal().innerHTML;
    assert.ok(!html.includes('<script>') && !html.includes('<svg onload=') && !html.includes('<img src=x'));
    assert.ok(html.includes('&lt;script&gt;'));
  });

  await test('Offline modal offers no Redact/Justify; nothing is sent', async () => {
    for (const reply of [undefined, { success: false, data: { blocked: true, reason: 'SERVICE_UNAVAILABLE', violations: [{ type: 'SERVICE_UNAVAILABLE' }] } }]) {
      const p = openSite('claude', { CHECK_PROMPT: () => reply });
      p.key(p.editor);
      await settle();
      const m = p.modal();
      assert.ok(m, 'fail-closed modal shown');
      assert.strictEqual(m.getElementById('pgrd-btn-mask'), null);
      assert.strictEqual(m.getElementById('pgrd-btn-justify'), null);
      assert.ok(m.getElementById('pgrd-btn-cancel'));
      assert.strictEqual(p.pageClicks.length, 0);
    }
  });

  await test('Redact & Send is not offered when the backend sent no redacted text', async () => {
    const p = openSite('gemini', handlers({ success: true, data: { ...BLOCK.data, redacted_prompt: null } }));
    p.click(p.send);
    await settle();
    assert.strictEqual(p.modal().getElementById('pgrd-btn-mask'), null);
    assert.ok(p.modal().getElementById('pgrd-btn-justify'));
  });

  await test('Cancel closes the modal, logs CANCELLED, sends nothing and re-enables sending', async () => {
    const p = openSite('chatgpt', handlers(BLOCK));
    p.key(p.editor);
    await settle();
    p.modal().getElementById('pgrd-btn-cancel').onclick();
    assert.strictEqual(p.document.getElementById('pgrd-root'), null);
    assert.strictEqual(p.ofType('LOG_INCIDENT')[0].data.action, 'CANCELLED');
    assert.strictEqual(p.pageClicks.length, 0);
    p.key(p.editor);
    await settle();
    assert.strictEqual(p.ofType('CHECK_PROMPT').length, 2, 'a new attempt is analyzed again');
  });

  await test('Closing a fail-closed notice (unknown editor, too long, offline) logs no incident', async () => {
    const unknown = openSite('chatgpt', handlers(ALLOW));
    unknown.key(unknown.el('textarea', { text: 'x' }));
    const tooLong = openSite('chatgpt', handlers(BLOCK), 'a'.repeat(100001));
    tooLong.key(tooLong.editor);
    const offline = openSite('chatgpt', handlers(undefined));
    offline.key(offline.editor);
    await settle();
    for (const [name, p] of [['unknown', unknown], ['tooLong', tooLong], ['offline', offline]]) {
      p.modal().getElementById('pgrd-btn-cancel').onclick();
      await settle();
      assert.strictEqual(p.document.getElementById('pgrd-root'), null, `${name}: modal closed`);
      assert.strictEqual(p.ofType('LOG_INCIDENT').length, 0, `${name}: no incident logged`);
    }
  });

  await test('A failing CANCELLED log does not matter', async () => {
    const p = openSite('chatgpt', handlers(BLOCK, undefined));
    p.key(p.editor);
    await settle();
    p.modal().getElementById('pgrd-btn-cancel').onclick();
    await settle();
    assert.strictEqual(p.document.getElementById('pgrd-root'), null);
    assert.strictEqual(p.pageClicks.length, 0);
  });

  section('Justify & Send');

  await test('Justification needs at least 10 characters', async () => {
    const p = openSite('chatgpt', handlers(BLOCK), 'Top secret financials');
    p.key(p.editor);
    await settle();
    const m = p.modal();
    const button = m.getElementById('pgrd-btn-justify');
    button.onclick();
    assert.strictEqual(m.getElementById('pgrd-justification-box').style.display, 'block');
    for (const tooShort of ['short', '   123456789   ', '']) {
      m.getElementById('pgrd-justification-text').value = tooShort;
      m.getElementById('pgrd-justification-error').style.display = 'none';
      button.onclick();
      assert.strictEqual(m.getElementById('pgrd-justification-error').style.display, 'block', `"${tooShort}" must be refused`);
    }
    await settle();
    assert.strictEqual(p.ofType('LOG_INCIDENT').length, 0, 'nothing logged or sent yet');
    justify(p);
    await settle();
    assert.strictEqual(p.ofType('LOG_INCIDENT')[0].data.justification, JUSTIFICATION);
    assert.strictEqual(p.pageClicks.length, 1);
  });

  section('Audit log before sending');

  await test('JUSTIFIED: nothing is sent until the log request succeeded', async () => {
    const log = deferred();
    const p = openSite('claude', { CHECK_PROMPT: () => BLOCK, LOG_INCIDENT: () => log.promise });
    p.key(p.editor);
    await settle();
    justify(p);
    await settle();
    assert.strictEqual(p.ofType('LOG_INCIDENT').length, 1);
    assert.strictEqual(p.pageClicks.length, 0, 'still waiting for the audit record');
    log.resolve(LOGGED);
    await settle();
    assert.strictEqual(p.pageClicks.length, 1);
  });

  await test('JUSTIFIED: log failure stops the send, tells the user, and a retry can succeed', async () => {
    let logWorks = false;
    const p = openSite('claude', { CHECK_PROMPT: () => BLOCK, LOG_INCIDENT: () => (logWorks ? LOGGED : undefined) });
    p.key(p.editor);
    await settle();
    justify(p);
    await settle();
    assert.strictEqual(p.pageClicks.length, 0, 'prompt must not be sent without an audit record');
    assert.ok(p.modal(), 'modal stays open');
    assert.strictEqual(p.modal().getElementById('pgrd-audit-error').style.display, 'block');
    assert.ok(p.modal().innerHTML.includes('Denetim kaydı yazılamadı, gönderim durduruldu'));
    logWorks = true;
    p.modal().getElementById('pgrd-btn-justify').onclick();
    await settle();
    assert.strictEqual(p.pageClicks.length, 1);
  });

  await test('REDACTED: log failure stops the send and leaves the editor untouched', async () => {
    const p = openSite('chatgpt', handlers(BLOCK, { success: false, error: 'HTTP 500' }));
    p.key(p.editor);
    await settle();
    p.modal().getElementById('pgrd-btn-mask').onclick();
    await sleep(150);
    assert.strictEqual(p.pageClicks.length, 0);
    assert.strictEqual(p.editor.value, 'Gizli 12345678901');
    assert.strictEqual(p.modal().getElementById('pgrd-audit-error').style.display, 'block');
  });

  await test('The log message carries no original prompt', async () => {
    const p = openSite('claude', handlers(BLOCK), 'sk-proj-VERYSECRET');
    p.key(p.editor);
    await settle();
    justify(p);
    await settle();
    for (const m of p.ofType('LOG_INCIDENT')) {
      assert.ok(!('original_prompt' in m.data));
      assert.ok(!JSON.stringify(m).includes('VERYSECRET'));
    }
  });

  section('Text must not change between analysis and send');

  await test('Clean prompt, unchanged: sent exactly once', async () => {
    const p = openSite('chatgpt', handlers(ALLOW), 'Merhaba dunya');
    p.key(p.editor);
    await settle();
    assert.strictEqual(p.pageClicks.length, 1);
    assert.strictEqual(p.ofType('CHECK_PROMPT').length, 1);
  });

  await test('Text pasted while analysis runs is not sent; the new text is analyzed instead', async () => {
    const first = deferred();
    let calls = 0;
    const p = openSite('chatgpt', {
      CHECK_PROMPT: (m) => (++calls === 1 ? first.promise : m.prompt.includes('sk-live') ? BLOCK : ALLOW)
    }, 'Merhaba dunya');
    p.key(p.editor);
    await settle();
    typeText(p.editor, 'Merhaba dunya sk-live-0123456789abcdef'); // pasted during the wait
    first.resolve(ALLOW);
    await settle();
    assert.strictEqual(p.pageClicks.length, 0, 'the unchecked text must not go out');
    assert.strictEqual(p.ofType('CHECK_PROMPT').length, 2);
    assert.ok(p.ofType('CHECK_PROMPT')[1].prompt.includes('sk-live'));
    assert.ok(p.modal(), 'the new text was blocked and the user is asked');
  });

  await test('Text changed to something clean during analysis is re-analyzed, then sent', async () => {
    const first = deferred();
    let calls = 0;
    const p = openSite('claude', { CHECK_PROMPT: () => (++calls === 1 ? first.promise : ALLOW) }, 'one');
    p.key(p.editor);
    await settle();
    typeText(p.editor, 'two');
    first.resolve(ALLOW);
    await settle();
    assert.strictEqual(p.ofType('CHECK_PROMPT').map((m) => m.prompt).join(','), 'one,two');
    assert.strictEqual(p.pageClicks.length, 1);
  });

  await test('Text that keeps changing is eventually dropped, never sent unchecked', async () => {
    let n = 0;
    const p = openSite('chatgpt', {
      CHECK_PROMPT: () => { typeText(p.editor, `changed ${++n}`); return ALLOW; }
    });
    p.key(p.editor);
    await settle();
    assert.strictEqual(p.pageClicks.length, 0);
    assert.ok(p.ofType('CHECK_PROMPT').length <= 3);
    p.key(p.editor); // the user can try again afterwards
    await settle();
    assert.ok(p.ofType('CHECK_PROMPT').length > 3);
  });

  await test('JUSTIFIED: text pasted while the audit record is written is not sent', async () => {
    const log = deferred();
    const p = openSite('claude', { CHECK_PROMPT: () => BLOCK, LOG_INCIDENT: () => log.promise });
    p.key(p.editor);
    await settle();
    justify(p);
    await settle();
    typeText(p.editor, 'Gizli 12345678901 plus 4929123456789012');
    log.resolve(LOGGED);
    await settle();
    assert.strictEqual(p.pageClicks.length, 0);
    assert.strictEqual(p.ofType('CHECK_PROMPT').length, 2, 'the changed text is analyzed again');
  });

  await test('REDACTED: the editor holds exactly the redacted text when sent; later edits stop the send', async () => {
    const p = openSite('claude', handlers(BLOCK));
    p.key(p.editor);
    await settle();
    p.modal().getElementById('pgrd-btn-mask').onclick();
    await sleep(150);
    assert.strictEqual(p.editor.innerText, 'Gizli [GİZLİ_TCKN]');
    assert.strictEqual(p.pageClicks.length, 1);

    // second run: something is pasted right after the redacted text was written
    const q = openSite('claude', handlers(BLOCK));
    q.key(q.editor);
    await settle();
    q.modal().getElementById('pgrd-btn-mask').onclick();
    await sleep(30);
    typeText(q.editor, 'Gizli [GİZLİ_TCKN] 4929123456789012');
    await sleep(150);
    assert.strictEqual(q.pageClicks.length, 0);
  });

  section('Review fixes: labels, editor write, exact comparison');

  const labelOf = async (type) => {
    const p = openSite('chatgpt', handlers({ ...BLOCK, data: { ...BLOCK.data, violations: [{ type, value_masked: 'x' }] } }));
    p.key(p.editor);
    await settle();
    return p.modal().innerHTML;
  };
  for (const [type, label] of [
    ['TCKN', 'T.C. Kimlik No'], ['CREDIT_CARD', 'Kredi Kartı'], ['API_KEY', 'API Anahtarı / Token'],
    ['IBAN', 'IBAN'], ['JWT', 'JWT Oturum Anahtarı'], ['PRIVATE_KEY', 'Özel Anahtar (PEM)'],
    ['SOMETHING_NEW', 'Hassas Veri']
  ]) {
    await test(`Modal label: ${type} -> ${label}`, async () => {
      const html = await labelOf(type);
      assert.ok(html.includes(label), `missing label ${label}`);
      if (type !== 'TCKN') assert.ok(!html.includes('T.C. Kimlik No'), 'must not fall back to the TCKN label');
    });
  }

  await test('contenteditable: execCommand path is used and innerHTML is left alone', async () => {
    const p = openSite('claude', handlers(BLOCK));
    const calls = [];
    p.exec = (cmd, value) => {
      calls.push(cmd);
      if (cmd === 'insertText') p.editor.innerText = value;
      return true;
    };
    p.key(p.editor);
    await settle();
    p.modal().getElementById('pgrd-btn-mask').onclick();
    await sleep(150);
    assert.deepStrictEqual(calls, ['selectAll', 'insertText']);
    assert.strictEqual(p.editor.innerHTML, '', 'no innerHTML fallback');
    assert.strictEqual(p.editor.innerText, 'Gizli [GİZLİ_TCKN]');
    assert.strictEqual(p.pageClicks.length, 1);
  });

  await test('contenteditable: execCommand returns false -> innerHTML fallback', async () => {
    const p = openSite('claude', handlers(BLOCK));
    p.exec = () => false;
    p.key(p.editor);
    await settle();
    p.modal().getElementById('pgrd-btn-mask').onclick();
    await sleep(150);
    assert.ok(p.editor.innerHTML.includes('<p>Gizli [GİZLİ_TCKN]</p>'));
    assert.strictEqual(p.pageClicks.length, 1);
  });

  await test('contenteditable: execCommand "succeeds" but editor text is wrong -> innerHTML fallback', async () => {
    const p = openSite('claude', handlers(BLOCK));
    p.exec = (cmd) => { if (cmd === 'insertText') p.editor.innerText = 'garbage'; return true; };
    p.key(p.editor);
    await settle();
    p.modal().getElementById('pgrd-btn-mask').onclick();
    await sleep(150);
    assert.ok(p.editor.innerHTML.includes('<p>Gizli [GİZLİ_TCKN]</p>'));
    assert.strictEqual(p.pageClicks.length, 1);
  });

  await test('Exact comparison: text differing only in spaces is analyzed again, not sent as approved', async () => {
    const first = deferred();
    let calls = 0;
    const p = openSite('chatgpt', { CHECK_PROMPT: () => (++calls === 1 ? first.promise : ALLOW) }, 'no 100000001  46');
    p.key(p.editor);
    await settle();
    typeText(p.editor, 'no 100000001 46'); // spaces differ only
    first.resolve(ALLOW);
    await settle();
    assert.deepStrictEqual(p.ofType('CHECK_PROMPT').map((m) => m.prompt), ['no 100000001  46', 'no 100000001 46']);
  });

  await test('Line-break differences alone are still ignored (<p> blocks vs newlines)', async () => {
    const p = openSite('claude', handlers(ALLOW), 'a\nb');
    p.key(p.editor);
    await sleep(0);
    typeText(p.editor, 'a\n\nb');
    await settle();
    assert.strictEqual(p.ofType('CHECK_PROMPT').length, 1);
    assert.strictEqual(p.pageClicks.length, 1);
  });

  section('Fail closed: unrecognized editor, Turkish send button, early load');

  await test('Enter in an unknown contenteditable is not forwarded and the fail-closed modal is shown', async () => {
    const p = openSite('claude', handlers(ALLOW));
    const unknown = p.el('div', { attrs: { contenteditable: 'true' }, text: 'Gizli 12345678901' });
    const ev = p.key(unknown);
    assert.strictEqual(ev.defaultPrevented, true);
    assert.strictEqual(ev.immediatePropagationStopped, true);
    assert.ok(p.modal(), 'modal must be shown');
    assert.ok(p.modal().innerHTML.includes('Editör tanınamadı'), 'modal must give the editor-not-recognized reason');
    assert.strictEqual(p.modal().getElementById('pgrd-btn-justify'), null, 'no send-anyway button');
    assert.strictEqual(p.ofType('CHECK_PROMPT').length, 0);
  });

  await test('Unknown editor: Shift+Enter and IME composition are not blocked; textarea is blocked like contenteditable', async () => {
    const p = openSite('chatgpt', handlers(ALLOW));
    const stray = p.el('textarea', { text: 'x' });
    assert.strictEqual(p.key(stray, { shiftKey: true }).defaultPrevented, false);
    assert.strictEqual(p.key(stray, { isComposing: true }).defaultPrevented, false);
    assert.strictEqual(p.modal(), null);
    assert.strictEqual(p.key(stray).defaultPrevented, true);
    assert.ok(p.modal());
  });

  await test('Enter in a plain input[type=text] is not blocked', async () => {
    const p = openSite('claude', handlers(ALLOW));
    const input = p.el('input', { attrs: { type: 'text' } });
    const ev = p.key(input);
    assert.strictEqual(ev.defaultPrevented, false);
    assert.strictEqual(ev.immediatePropagationStopped, false);
    assert.strictEqual(p.modal(), null);
  });

  await test('Claude: a click on a button labelled "Mesajı gönder" is intercepted', async () => {
    const p = openSite('claude', handlers(BLOCK));
    p.send.setAttribute('aria-label', 'Mesajı gönder');
    const ev = p.click(p.send);
    assert.strictEqual(ev.defaultPrevented, true);
    assert.strictEqual(p.pageClicks.length, 0);
    await settle();
    assert.strictEqual(p.ofType('CHECK_PROMPT').length, 1);
    assert.ok(p.modal());
  });

  await test('Editor not recognized: a click on any site\'s send button is not forwarded and the fail-closed modal is shown', async () => {
    for (const site of ['chatgpt', 'claude', 'gemini']) {
      const p = openSite(site, handlers(ALLOW));
      p.editor.remove(); // the site changed its markup: no recognized editor
      const ev = p.click(p.send);
      assert.strictEqual(ev.defaultPrevented, true, `${site}: click must be prevented`);
      assert.strictEqual(p.pageClicks.length, 0, `${site}: click must not reach the page`);
      assert.ok(p.modal(), `${site}: modal must be shown`);
      assert.ok(p.modal().innerHTML.includes('Editör tanınamadı'), `${site}: editor-not-recognized reason expected`);
      assert.strictEqual(p.ofType('CHECK_PROMPT').length, 0, `${site}: nothing to analyze`);
    }
  });

  await test('A send button that is not the composer\'s (edited message) is held back while the editor is recognized', async () => {
    const p = openSite('chatgpt', handlers(ALLOW));
    const editBox = p.el('form');
    const editSend = p.el('button', { attrs: { 'data-testid': 'send-button' }, parent: editBox });
    const clicks = [];
    editSend.addEventListener('click', (e) => clicks.push(e));
    const ev = p.click(editSend);
    assert.strictEqual(ev.defaultPrevented, true);
    assert.strictEqual(clicks.length, 0);
    assert.ok(p.modal().innerHTML.includes('Editör tanınamadı'));
    assert.strictEqual(p.ofType('CHECK_PROMPT').length, 0);
  });

  await test('An icon inside a send button counts as a click on the button', async () => {
    const p = openSite('gemini', handlers(ALLOW));
    p.editor.remove();
    const icon = p.el('svg', { parent: p.send });
    const ev = p.click(icon);
    assert.strictEqual(ev.defaultPrevented, true);
    assert.strictEqual(p.pageClicks.length, 0);
    assert.ok(p.modal());
  });

  await test('Unrelated clicks are not blocked, with or without a recognized editor', async () => {
    for (const removeEditor of [false, true]) {
      const p = openSite('claude', handlers(ALLOW));
      if (removeEditor) p.editor.remove();
      const other = p.el('button', { attrs: { 'aria-label': 'Copy' } });
      const ev = p.click(other);
      assert.strictEqual(ev.defaultPrevented, false);
      assert.strictEqual(p.modal(), null);
    }
  });

  await test('Claude: "Mesaj gönder" is intercepted, but a nearby "Geri bildirim gönder" button is not', async () => {
    const p = openSite('claude', handlers(BLOCK));
    const feedback = p.el('button', { attrs: { 'aria-label': 'Geri bildirim gönder' }, parent: p.box });
    const feedbackClicks = [];
    feedback.addEventListener('click', (e) => feedbackClicks.push(e));
    assert.strictEqual(p.click(feedback).defaultPrevented, false);
    assert.strictEqual(feedbackClicks.length, 1);
    assert.strictEqual(p.modal(), null);
    p.send.setAttribute('aria-label', 'Mesaj gönder');
    assert.strictEqual(p.click(p.send).defaultPrevented, true);
    assert.strictEqual(p.pageClicks.length, 0);
    await settle();
    assert.strictEqual(p.ofType('CHECK_PROMPT').length, 1);
  });

  await test('Listeners are on window: a page capture listener on document that stops propagation cannot hide Enter or a click', async () => {
    const stop = (e) => e.stopImmediatePropagation();
    const beforeLoad = (page) => {
      page.document.addEventListener('keydown', stop, true);
      page.document.addEventListener('click', stop, true);
    };
    const p = openSite('claude', handlers(ALLOW), 'Merhaba', { beforeLoad });
    p.key(p.editor);
    await settle();
    assert.strictEqual(p.ofType('CHECK_PROMPT').length, 1, 'Enter: CHECK_PROMPT must be sent');
    await sleep(0);
    const q = openSite('claude', handlers(ALLOW), 'Merhaba', { beforeLoad });
    q.click(q.send);
    await settle();
    assert.strictEqual(q.ofType('CHECK_PROMPT').length, 1, 'click: CHECK_PROMPT must be sent');
  });

  await test('Loading the script with document.body === null does not throw', () => {
    assert.doesNotThrow(() => loadContent('claude.ai', handlers(ALLOW), { body: false }));
  });

  done();
})();
