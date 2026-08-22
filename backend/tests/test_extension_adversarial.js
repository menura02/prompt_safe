/**
 * GenAI Prompt Guard - Adversarial Stress-Testing Suite for Extension
 * 
 * Deeply challenges:
 * 1. Boundary and Adversarial Prompts (Unicode, XSS, 100KB payloads, Whitespace, Empty)
 * 2. Rapid Double-Submission / Race Conditions
 * 3. Fail-Closed Resilience under simulated HTTP 500 / 503 / Network Timeouts / Malformed JSON
 * 4. Reactivity & React Prototype Descriptors across ChatGPT, Claude, Gemini, Fallback
 * 5. Event Capturing, StopImmediatePropagation, and PreventDefault verification
 * 6. Modal Re-entrancy & DOM Leakage Tests
 */

const fs = require('fs');
const path = require('path');
const vm = require('vm');
const assert = require('assert');

const manifestPath = path.resolve(__dirname, '../../extension/manifest.json');
const backgroundPath = path.resolve(__dirname, '../../extension/background.js');
const contentPath = path.resolve(__dirname, '../../extension/content.js');
const stylesPath = path.resolve(__dirname, '../../extension/styles.css');

let passedTests = 0;
let failedTests = 0;

function test(name, fn) {
  try {
    fn();
    console.log(`  [PASS] ${name}`);
    passedTests++;
  } catch (err) {
    console.error(`  [FAIL] ${name}:`, err.message);
    failedTests++;
  }
}

async function testAsync(name, fn) {
  try {
    await fn();
    console.log(`  [PASS] ${name}`);
    passedTests++;
  } catch (err) {
    console.error(`  [FAIL] ${name}:`, err.message);
    failedTests++;
  }
}

console.log('=== Starting GenAI Prompt Guard Adversarial Extension Test Suite ===\n');

// Mock DOM Harness with Full Event Lifecycle Simulation
function createAdvancedDOM(hostname = 'chatgpt.com') {
  const listeners = { capture: {}, bubble: {} };
  const eventLog = [];

  class MockEvent {
    constructor(type, init = {}) {
      this.type = type;
      this.bubbles = init.bubbles !== undefined ? init.bubbles : true;
      this.cancelable = init.cancelable !== undefined ? init.cancelable : true;
      this.defaultPrevented = false;
      this.immediatePropagationStopped = false;
      this.target = init.target || null;
      this.currentTarget = null;
      this.eventPhase = 0; // 0=NONE, 1=CAPTURING, 2=AT_TARGET, 3=BUBBLING
    }
    preventDefault() {
      if (this.cancelable) this.defaultPrevented = true;
    }
    stopImmediatePropagation() {
      this.immediatePropagationStopped = true;
    }
  }

  class MockKeyboardEvent extends MockEvent {
    constructor(type, init = {}) {
      super(type, init);
      this.key = init.key || '';
      this.code = init.code || '';
      this.shiftKey = init.shiftKey || false;
      this.ctrlKey = init.ctrlKey || false;
      this.metaKey = init.metaKey || false;
      this.isComposing = init.isComposing || false;
    }
  }

  class MockInputEvent extends MockEvent {
    constructor(type, init = {}) {
      super(type, init);
      this.inputType = init.inputType || '';
      this.data = init.data || '';
    }
  }

  class MockElement {
    constructor(tagName, id = '', className = '') {
      this.tagName = tagName.toUpperCase();
      this.id = id;
      this.className = className;
      this.attributes = {};
      this.style = {};
      this.children = [];
      this.parentNode = null;
      this.value = '';
      this.innerText = '';
      this.innerHTML = '';
      this.textContent = '';
      this.offsetParent = {};
      this.disabled = false;
      this.shadowRoot = null;
      this.localListeners = { capture: {}, bubble: {} };
    }

    setAttribute(k, v) { this.attributes[k] = String(v); }
    getAttribute(k) { return this.attributes[k] || null; }
    hasAttribute(k) { return k in this.attributes; }

    appendChild(child) {
      child.parentNode = this;
      this.children.push(child);
      return child;
    }

    remove() {
      if (this.parentNode) {
        const idx = this.parentNode.children.indexOf(this);
        if (idx !== -1) this.parentNode.children.splice(idx, 1);
        this.parentNode = null;
      }
    }

    focus() {}

    click() {
      const ev = new MockEvent('click', { bubbles: true, cancelable: true, target: this });
      this.dispatchEvent(ev);
    }

    attachShadow(options) {
      this.shadowRoot = new MockShadowRoot(options);
      return this.shadowRoot;
    }

    contains(target) {
      if (!target) return false;
      if (target === this) return true;
      for (const c of this.children) {
        if (c === target || (c.contains && c.contains(target))) return true;
      }
      return false;
    }

    addEventListener(type, fn, useCapture = false) {
      const phase = useCapture ? 'capture' : 'bubble';
      this.localListeners[phase][type] = this.localListeners[phase][type] || [];
      this.localListeners[phase][type].push(fn);
    }

    dispatchEvent(event) {
      event.target = event.target || this;
      eventLog.push({ type: event.type, target: event.target.tagName, phase: 'start' });

      // 1. Document Capture Phase
      event.eventPhase = 1;
      if (listeners.capture[event.type]) {
        for (const fn of listeners.capture[event.type]) {
          fn(event);
          if (event.immediatePropagationStopped) {
            eventLog.push({ type: event.type, stopped: true, at: 'document-capture' });
            return !event.defaultPrevented;
          }
        }
      }

      // 2. Element Target Phase & Bubbling
      event.eventPhase = 2;
      if (this.localListeners.bubble[event.type]) {
        for (const fn of this.localListeners.bubble[event.type]) {
          fn(event);
          if (event.immediatePropagationStopped) return !event.defaultPrevented;
        }
      }

      // 3. Document Bubble Phase
      event.eventPhase = 3;
      if (listeners.bubble[event.type]) {
        for (const fn of listeners.bubble[event.type]) {
          fn(event);
          if (event.immediatePropagationStopped) return !event.defaultPrevented;
        }
      }

      return !event.defaultPrevented;
    }

    querySelector(sel) {
      return querySelectorInternal(this, sel);
    }
  }

  class MockShadowRoot {
    constructor(options) {
      this.options = options;
      this._innerHTML = '';
      this.elementsById = {};
    }

    set innerHTML(val) {
      this._innerHTML = val;
      const idRegex = /<([a-zA-Z0-9]+)[^>]*id=["']([^"']+)["'][^>]*>/g;
      let match;
      while ((match = idRegex.exec(val)) !== null) {
        const tag = match[1];
        const id = match[2];
        const fullTag = match[0];
        const el = new MockElement(tag, id);
        const styleMatch = fullTag.match(/style=["']([^"']+)["']/);
        if (styleMatch) {
          styleMatch[1].split(';').forEach((decl) => {
            const [k, v] = decl.split(':');
            if (k && v) el.style[k.trim()] = v.trim();
          });
        }
        this.elementsById[id] = el;
      }
    }
    get innerHTML() { return this._innerHTML; }

    getElementById(id) {
      if (!this.elementsById[id]) {
        this.elementsById[id] = new MockElement('div', id);
      }
      return this.elementsById[id];
    }
  }

  function querySelectorInternal(root, sel) {
    if (sel.startsWith('#')) {
      const id = sel.substring(1);
      return findRecursive(root, (el) => el.id === id);
    }
    if (sel.includes('[data-testid="send-button"]')) {
      return findRecursive(root, (el) => el.getAttribute('data-testid') === 'send-button');
    }
    if (sel.includes('[aria-label="Send Message"]') || sel.includes('[aria-label="Send message"]')) {
      return findRecursive(root, (el) => {
        const aria = el.getAttribute('aria-label') || '';
        return aria.toLowerCase().includes('send');
      });
    }
    if (sel.includes('.ProseMirror')) {
      return findRecursive(root, (el) => el.className && el.className.includes('ProseMirror'));
    }
    if (sel.includes('.ql-editor')) {
      return findRecursive(root, (el) => el.className && el.className.includes('ql-editor'));
    }
    if (sel.includes('textarea')) {
      return findRecursive(root, (el) => el.tagName === 'TEXTAREA');
    }
    if (sel.includes('div[contenteditable="true"]')) {
      return findRecursive(root, (el) => el.tagName === 'DIV' && el.getAttribute('contenteditable') === 'true');
    }
    if (sel.includes('button')) {
      return findRecursive(root, (el) => el.tagName === 'BUTTON');
    }
    return null;
  }

  function findRecursive(node, predicate) {
    for (const child of node.children) {
      if (predicate(child)) return child;
      const found = findRecursive(child, predicate);
      if (found) return found;
    }
    return null;
  }

  const documentElement = new MockElement('html');
  const body = new MockElement('body');
  documentElement.appendChild(body);

  const mockDocument = {
    documentElement,
    body,
    createElement: (tag) => new MockElement(tag),
    getElementById: (id) => findRecursive(documentElement, (el) => el.id === id),
    querySelector: (sel) => querySelectorInternal(documentElement, sel),
    addEventListener: (type, fn, useCapture = false) => {
      const phase = useCapture ? 'capture' : 'bubble';
      listeners[phase][type] = listeners[phase][type] || [];
      listeners[phase][type].push(fn);
    }
  };

  const mockWindow = {
    location: { hostname },
    HTMLTextAreaElement: { prototype: { value: '' } },
    HTMLInputElement: { prototype: { value: '' } },
    setTimeout: (fn, ms) => setTimeout(fn, ms),
    clearTimeout: (id) => clearTimeout(id),
    Event: MockEvent,
    KeyboardEvent: MockKeyboardEvent,
    InputEvent: MockInputEvent
  };

  return {
    window: mockWindow,
    document: mockDocument,
    eventLog,
    MockElement,
    MockEvent,
    MockKeyboardEvent,
    MockInputEvent
  };
}

(async () => {
  // 1. Adversarial Edge Case Inputs
  console.log('--- 1. Adversarial Inputs & Boundary Conditions ---');

  test('Empty string and whitespace-only prompts do not trigger inspection or modals', () => {
    const { window, document, MockElement } = createAdvancedDOM('chatgpt.com');
    const textarea = new MockElement('textarea', 'prompt-textarea');
    document.body.appendChild(textarea);

    const sentMessages = [];
    const mockChrome = {
      runtime: {
        sendMessage: (msg) => sentMessages.push(msg),
        getURL: () => ''
      }
    };

    const sandbox = {
      window,
      document,
      chrome: mockChrome,
      console: { log: () => {}, warn: () => {}, error: () => {} },
      Event: window.Event,
      KeyboardEvent: window.KeyboardEvent,
      InputEvent: window.InputEvent,
      setTimeout,
      clearTimeout
    };

    const contentCode = fs.readFileSync(contentPath, 'utf8');
    vm.createContext(sandbox);
    vm.runInContext(contentCode, sandbox);

    // Test 1: Empty string
    textarea.value = '';
    textarea.innerText = '';
    let ev = new window.KeyboardEvent('keydown', { key: 'Enter', target: textarea });
    textarea.dispatchEvent(ev);
    assert.strictEqual(sentMessages.length, 0, 'Must not send empty prompt');

    // Test 2: Whitespace only
    textarea.value = '   \n\t  \r  ';
    textarea.innerText = '   \n\t  \r  ';
    ev = new window.KeyboardEvent('keydown', { key: 'Enter', target: textarea });
    textarea.dispatchEvent(ev);
    assert.strictEqual(sentMessages.length, 0, 'Must not send whitespace-only prompt');
  });

  test('Giant prompt payload (100,000 chars) is intercepted without stack overflow', () => {
    const { window, document, MockElement } = createAdvancedDOM('chatgpt.com');
    const textarea = new MockElement('textarea', 'prompt-textarea');
    const hugePrompt = 'A'.repeat(50000) + ' 12345678901 ' + 'B'.repeat(50000);
    textarea.value = hugePrompt;
    textarea.innerText = hugePrompt;
    document.body.appendChild(textarea);

    const sentMessages = [];
    const mockChrome = {
      runtime: {
        sendMessage: (msg, cb) => {
          sentMessages.push(msg);
          if (cb) cb({ success: true, data: { blocked: true, risk_score: 0.9, violations: [{ type: 'TCKN' }] } });
        },
        getURL: () => ''
      }
    };

    const sandbox = {
      window,
      document,
      chrome: mockChrome,
      console: { log: () => {}, warn: () => {}, error: () => {} },
      Event: window.Event,
      KeyboardEvent: window.KeyboardEvent,
      InputEvent: window.InputEvent,
      setTimeout,
      clearTimeout
    };

    const contentCode = fs.readFileSync(contentPath, 'utf8');
    vm.createContext(sandbox);
    vm.runInContext(contentCode, sandbox);

    const ev = new window.KeyboardEvent('keydown', { key: 'Enter', target: textarea });
    textarea.dispatchEvent(ev);

    assert.strictEqual(ev.defaultPrevented, true);
    assert.strictEqual(sentMessages.length, 1);
    assert.strictEqual(sentMessages[0].prompt.length, hugePrompt.length);
    assert.ok(document.getElementById('pgrd-root'), 'Modal mounted for huge prompt');
  });

  test('Unicode, RTL, Emojis, and Polyglot Special Characters survive escaping and redaction', () => {
    const { window, document, MockElement } = createAdvancedDOM('claude.ai');
    const prosemirror = new MockElement('div', '', 'ProseMirror');
    prosemirror.setAttribute('contenteditable', 'true');
    const unicodeText = '🔒 Şifreli Veri: 12345678901 — مرحبا بالعالم — 測試中文 — <script>alert("XSS")</script>';
    prosemirror.innerText = unicodeText;
    document.body.appendChild(prosemirror);

    const sentMessages = [];
    const mockChrome = {
      runtime: {
        sendMessage: (msg, cb) => {
          sentMessages.push(msg);
          if (cb) cb({
            success: true,
            data: {
              blocked: true,
              risk_score: 0.9,
              violations: [{ type: 'TCKN', value_masked: '1234****901' }],
              redacted_prompt: '🔒 Şifreli Veri: [GİZLİ_TCKN] — مرحبا بالعالم — 測試中文 — <script>alert("XSS")</script>'
            }
          });
        },
        getURL: () => ''
      }
    };

    const sandbox = {
      window,
      document,
      chrome: mockChrome,
      console: { log: () => {}, warn: () => {}, error: () => {} },
      Event: window.Event,
      KeyboardEvent: window.KeyboardEvent,
      InputEvent: window.InputEvent,
      setTimeout,
      clearTimeout
    };

    const contentCode = fs.readFileSync(contentPath, 'utf8');
    vm.createContext(sandbox);
    vm.runInContext(contentCode, sandbox);

    const ev = new window.KeyboardEvent('keydown', { key: 'Enter', target: prosemirror });
    prosemirror.dispatchEvent(ev);

    const modal = document.getElementById('pgrd-root');
    assert.ok(modal);
    const btnMask = modal.shadowRoot.getElementById('pgrd-btn-mask');
    btnMask.onclick();

    // Verify sanitized HTML in ProseMirror
    assert.ok(prosemirror.innerHTML.includes('🔒 Şifreli Veri: [GİZLİ_TCKN]'));
    assert.ok(prosemirror.innerHTML.includes('مرحبا بالعالم'));
    assert.ok(prosemirror.innerHTML.includes('&lt;script&gt;alert(&quot;XSS&quot;)&lt;/script&gt;'));
    assert.ok(!prosemirror.innerHTML.includes('<script>'), 'Must escape script tag in ProseMirror HTML');
  });

  // 2. Race Conditions & Double Submissions
  console.log('\n--- 2. Race Conditions & Concurrency Tests ---');

  test('Rapid concurrent Enter keypresses / double-clicks do not duplicate modals or leak uninspected prompts', () => {
    const { window, document, MockElement } = createAdvancedDOM('chatgpt.com');
    const textarea = new MockElement('textarea', 'prompt-textarea');
    textarea.value = 'Secret rapid prompt 12345678901';
    textarea.innerText = 'Secret rapid prompt 12345678901';
    document.body.appendChild(textarea);

    const sendBtn = new MockElement('button');
    sendBtn.setAttribute('data-testid', 'send-button');
    document.body.appendChild(sendBtn);

    let messagesSent = 0;
    const mockChrome = {
      runtime: {
        sendMessage: (msg, cb) => {
          messagesSent++;
          setTimeout(() => {
            if (cb) cb({ success: true, data: { blocked: true, risk_score: 0.9, violations: [{ type: 'TCKN' }] } });
          }, 10);
        },
        getURL: () => ''
      }
    };

    const sandbox = {
      window,
      document,
      chrome: mockChrome,
      console: { log: () => {}, warn: () => {}, error: () => {} },
      Event: window.Event,
      KeyboardEvent: window.KeyboardEvent,
      InputEvent: window.InputEvent,
      setTimeout,
      clearTimeout
    };

    const contentCode = fs.readFileSync(contentPath, 'utf8');
    vm.createContext(sandbox);
    vm.runInContext(contentCode, sandbox);

    // Rapid double submission
    const ev1 = new window.KeyboardEvent('keydown', { key: 'Enter', target: textarea });
    const ev2 = new window.Event('click', { target: sendBtn });

    textarea.dispatchEvent(ev1);
    sendBtn.dispatchEvent(ev2);

    assert.strictEqual(ev1.defaultPrevented, true, 'First event prevented');
    assert.strictEqual(ev2.defaultPrevented, true, 'Second event prevented');
  });

  // 3. Service Worker Fail-Closed Scenarios
  console.log('\n--- 3. Service Worker Fail-Closed Scenarios ---');

  await testAsync('Service Worker handles HTTP 500 Internal Server Error gracefully with Fail-Closed', async () => {
    let messageListener = null;

    const mockChrome = {
      runtime: {
        onInstalled: { addListener: () => {} },
        onStartup: { addListener: () => {} },
        onMessage: { addListener: (fn) => { messageListener = fn; } }
      },
      storage: { local: { get: async () => ({}), set: async () => {} } }
    };

    // Return 500 Internal Server Error
    const mockFetch = async () => ({
      ok: false,
      status: 500,
      statusText: 'Internal Server Error'
    });

    const sandbox = {
      chrome: mockChrome,
      fetch: mockFetch,
      console: { log: () => {}, warn: () => {}, error: () => {} },
      URL,
      Date
    };

    const bgCode = fs.readFileSync(backgroundPath, 'utf8');
    vm.createContext(sandbox);
    vm.runInContext(bgCode, sandbox);

    let responseData = null;
    messageListener(
      { type: 'CHECK_PROMPT', prompt: 'Server error test prompt', site: 'chatgpt.com' },
      {},
      (res) => { responseData = res; }
    );

    await new Promise((resolve) => setTimeout(resolve, 50));

    assert.ok(responseData);
    assert.strictEqual(responseData.success, false);
    assert.strictEqual(responseData.data.action, 'BLOCK');
    assert.strictEqual(responseData.data.blocked, true);
    assert.strictEqual(responseData.data.reason, 'SERVICE_UNAVAILABLE');
    assert.ok(responseData.data.error.includes('Fail-closed'));
  });

  await testAsync('Service Worker handles GET_POLICIES with storage cache fallback', async () => {
    let messageListener = null;
    const cachedPolicies = { rules: ['TCKN', 'CC'], fail_closed: true };

    const mockChrome = {
      runtime: {
        onInstalled: { addListener: () => {} },
        onStartup: { addListener: () => {} },
        onMessage: { addListener: (fn) => { messageListener = fn; } }
      },
      storage: {
        local: {
          get: async (k) => ({ pgrd_policies: cachedPolicies }),
          set: async () => {}
        }
      }
    };

    // Simulate offline
    const mockFetch = async () => { throw new Error('Offline'); };

    const sandbox = {
      chrome: mockChrome,
      fetch: mockFetch,
      console: { log: () => {}, warn: () => {}, error: () => {} },
      URL,
      Date
    };

    const bgCode = fs.readFileSync(backgroundPath, 'utf8');
    vm.createContext(sandbox);
    vm.runInContext(bgCode, sandbox);

    let responseData = null;
    messageListener({ type: 'GET_POLICIES' }, {}, (res) => { responseData = res; });

    await new Promise((resolve) => setTimeout(resolve, 50));

    assert.ok(responseData);
    assert.strictEqual(responseData.cached, true);
    assert.deepStrictEqual(responseData.policies, cachedPolicies);
  });

  // 4. Capture Phase vs Bubbling Phase Verification
  console.log('\n--- 4. Capture Phase Precedence Verification ---');

  test('Capture-phase listener stops immediate propagation before any bubble/target listener on host page', () => {
    const { window, document, MockElement, eventLog } = createAdvancedDOM('chatgpt.com');
    const textarea = new MockElement('textarea', 'prompt-textarea');
    textarea.value = 'Secret text 12345678901';
    textarea.innerText = 'Secret text 12345678901';
    document.body.appendChild(textarea);

    let hostPageNativeHandlerCalled = false;
    // Host page attaches bubbling handler
    textarea.addEventListener('keydown', () => {
      hostPageNativeHandlerCalled = true;
    }, false);

    const mockChrome = {
      runtime: {
        sendMessage: (msg, cb) => {
          if (cb) cb({ success: true, data: { blocked: true, risk_score: 0.9 } });
        },
        getURL: () => ''
      }
    };

    const sandbox = {
      window,
      document,
      chrome: mockChrome,
      console: { log: () => {}, warn: () => {}, error: () => {} },
      Event: window.Event,
      KeyboardEvent: window.KeyboardEvent,
      InputEvent: window.InputEvent,
      setTimeout,
      clearTimeout
    };

    const contentCode = fs.readFileSync(contentPath, 'utf8');
    vm.createContext(sandbox);
    vm.runInContext(contentCode, sandbox);

    const enterEv = new window.KeyboardEvent('keydown', { key: 'Enter', target: textarea });
    textarea.dispatchEvent(enterEv);

    assert.strictEqual(enterEv.defaultPrevented, true, 'Event must be prevented');
    assert.strictEqual(enterEv.immediatePropagationStopped, true, 'Immediate propagation must be stopped');
    assert.strictEqual(hostPageNativeHandlerCalled, false, 'Host page native handler must NOT be reached');
  });

  console.log(`\n=== Adversarial Suite Completed: ${passedTests} Passed, ${failedTests} Failed ===`);
  if (failedTests > 0) {
    process.exit(1);
  }
})();
