/**
 * Shared test helpers (not a test itself): a tiny test runner, a mock DOM with a small
 * CSS selector matcher, and loaders that run background.js / content.js in a vm sandbox.
 * No dependencies; run the tests with `node extension/tests/<name>.test.js`.
 */

const fs = require('fs');
const path = require('path');
const vm = require('vm');

const EXT = path.resolve(__dirname, '..');
const read = (name) => fs.readFileSync(path.join(EXT, name), 'utf8');
const quiet = { log: () => {}, warn: () => {}, error: () => {} };
const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));
const settle = async () => { for (let i = 0; i < 5; i++) await sleep(0); };

// --- Test runner --------------------------------------------------------------------

function createRunner(title) {
  let passed = 0;
  let failed = 0;
  return {
    section: (name) => console.log(`\n--- ${name} ---`),
    async test(name, fn) {
      try {
        await fn();
        console.log(`  [PASS] ${name}`);
        passed++;
      } catch (err) {
        console.error(`  [FAIL] ${name}: ${err.message}`);
        failed++;
      }
    },
    done() {
      console.log(`\n=== ${title}: ${passed} passed, ${failed} failed ===`);
      if (failed > 0) process.exit(1);
    }
  };
}

// --- Mock DOM ------------------------------------------------------------------------

class MockEvent {
  constructor(type, init = {}) {
    Object.assign(this, { bubbles: true, cancelable: true }, init);
    this.type = type;
    this.defaultPrevented = false;
    this.immediatePropagationStopped = false;
  }
  preventDefault() { if (this.cancelable) this.defaultPrevented = true; }
  stopImmediatePropagation() { this.immediatePropagationStopped = true; }
}

const unescapeHtml = (s) => s.replace(/&lt;/g, '<').replace(/&gt;/g, '>').replace(/&quot;/g, '"').replace(/&#039;/g, "'").replace(/&amp;/g, '&');

// Note: the mock's `i` flag lowercases non-ASCII letters too, but CSS `i` only ignores ASCII case.
// Matches one compound selector: tag, #id, .class, [attr], [attr="v"], [attr*="v"], optional " i" flag.
function matches(el, selector) {
  const tag = selector.match(/^[a-z0-9]*/i)[0];
  if (tag && el.tagName !== tag.toUpperCase()) return false;
  const parts = /#([\w-]+)|\.([\w-]+)|\[([\w-]+)(?:(\*?=)"([^"]*)"( i)?)?\]/g;
  let m;
  while ((m = parts.exec(selector.slice(tag.length)))) {
    const [, id, cls, attr, op, val, ci] = m;
    if (id && el.id !== id) return false;
    if (cls && !String(el.className).split(/\s+/).includes(cls)) return false;
    if (attr) {
      let actual = el.getAttribute(attr);
      if (actual === null) return false;
      if (op) {
        let expected = val;
        if (ci) { actual = actual.toLowerCase(); expected = expected.toLowerCase(); }
        if (op === '=' ? actual !== expected : !actual.includes(expected)) return false;
      }
    }
  }
  return true;
}

function find(root, predicate) {
  for (const child of root.children) {
    if (predicate(child)) return child;
    const found = find(child, predicate);
    if (found) return found;
  }
  return null;
}

function createPage(hostname) {
  const listeners = { windowCapture: {}, capture: {}, bubble: {} };

  class MockShadowRoot {
    constructor() { this.byId = {}; this._html = ''; }
    set innerHTML(html) {
      this._html = html;
      for (const m of html.matchAll(/<([a-z0-9]+)[^>]*\sid=["']([^"']+)["'][^>]*>/gi)) {
        const el = new MockElement(m[1], m[2]);
        const style = m[0].match(/style=["']([^"']+)["']/);
        if (style) {
          for (const decl of style[1].split(';')) {
            const [k, v] = decl.split(':');
            if (k && v) el.style[k.trim()] = v.trim();
          }
        }
        this.byId[m[2]] = el;
      }
    }
    get innerHTML() { return this._html; }
    getElementById(id) { return this.byId[id] || null; }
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
      this.textContent = '';
      this._html = '';
      this.offsetParent = {}; // "visible"
      this.disabled = false;
      this._shadow = null;
      this._mode = null;
      this.local = { bubble: {} };
    }
    get parentElement() { return this.parentNode; }
    // Like the browser: true for an element with contenteditable, and for its descendants.
    get isContentEditable() {
      return this.getAttribute('contenteditable') === 'true' || !!(this.parentNode && this.parentNode.isContentEditable);
    }
    // Like a browser: writing <p> paragraphs updates innerText, with a blank line between them.
    set innerHTML(html) {
      this._html = html;
      const paragraphs = [...html.matchAll(/<p>(.*?)<\/p>/g)].map((m) => unescapeHtml(m[1].replace(/<br>/g, '')));
      this.innerText = paragraphs.join('\n\n');
    }
    get innerHTML() { return this._html; }
    // A closed shadow root is invisible from outside, exactly like in Chrome.
    get shadowRoot() { return this._mode === 'open' ? this._shadow : null; }
    attachShadow({ mode }) {
      this._mode = mode;
      this._shadow = new MockShadowRoot();
      return this._shadow;
    }
    setAttribute(k, v) { this.attributes[k] = String(v); }
    getAttribute(k) { return k in this.attributes ? this.attributes[k] : null; }
    appendChild(child) {
      child.parentNode = this;
      this.children.push(child);
      return child;
    }
    remove() {
      if (this.parentNode) this.parentNode.children.splice(this.parentNode.children.indexOf(this), 1);
      this.parentNode = null;
    }
    focus() {}
    click() { this.dispatchEvent(new MockEvent('click')); }
    contains(target) { return target === this || this.children.some((c) => c.contains(target)); }
    addEventListener(type, fn) { (this.local.bubble[type] = this.local.bubble[type] || []).push(fn); }
    querySelector(selector) { return find(this, (el) => matches(el, selector)); }
    // Like Element.closest: this element or the nearest ancestor matching the selector.
    closest(selector) {
      for (let el = this; el; el = el.parentNode) if (matches(el, selector)) return el;
      return null;
    }
    dispatchEvent(event) {
      event.target = event.target || this;
      for (const phase of [listeners.windowCapture, listeners.capture, this.local.bubble, listeners.bubble]) {
        for (const fn of phase[event.type] || []) {
          fn(event);
          if (event.immediatePropagationStopped) return !event.defaultPrevented;
        }
      }
      return !event.defaultPrevented;
    }
  }

  const documentElement = new MockElement('html');
  const body = documentElement.appendChild(new MockElement('body'));
  const document = {
    documentElement,
    body,
    createElement: (tag) => new MockElement(tag),
    // Like Chrome: a command nobody implemented returns false. Tests set page.exec to emulate an editor.
    execCommand: (cmd, ui, value) => (page.exec ? page.exec(cmd, value) : false),
    getElementById: (id) => find(documentElement, (el) => el.id === id),
    querySelector: (selector) => documentElement.querySelector(selector),
    addEventListener: (type, fn, capture) => {
      const phase = capture ? listeners.capture : listeners.bubble;
      (phase[type] = phase[type] || []).push(fn);
    }
  };

  // Stands in for the browser's native value setter that content.js calls on textareas.
  const textareaProto = {};
  Object.defineProperty(textareaProto, 'value', { set(v) { this.value = v; }, configurable: true });

  const window = {
    location: { hostname },
    HTMLTextAreaElement: { prototype: textareaProto },
    HTMLInputElement: { prototype: textareaProto },
    // Capture listeners on window run before the ones on document, like in the browser.
    addEventListener: (type, fn, capture) => {
      const phase = capture ? listeners.windowCapture : listeners.bubble;
      (phase[type] = phase[type] || []).push(fn);
    }
  };

  const el = (tag, { id = '', cls = '', attrs = {}, text = '', parent = body } = {}) => {
    const e = new MockElement(tag, id, cls);
    for (const [k, v] of Object.entries(attrs)) e.setAttribute(k, v);
    e.value = tag === 'textarea' ? text : '';
    e.innerText = text;
    parent.appendChild(e);
    return e;
  };

  // The modal lives in a closed shadow root: tests reach it through the host element's private field.
  const modal = () => document.getElementById('pgrd-root')?._shadow || null;

  const key = (target, init = {}) => {
    const ev = new MockEvent('keydown', { key: 'Enter', shiftKey: false, isComposing: false, target, ...init });
    target.dispatchEvent(ev);
    return ev;
  };
  const click = (target) => {
    const ev = new MockEvent('click', { target });
    target.dispatchEvent(ev);
    return ev;
  };

  const page = { window, document, MockEvent, MockElement, el, modal, key, click, exec: null };
  return page;
}

// --- Loaders --------------------------------------------------------------------------

/**
 * Runs content.js on `hostname`. `handlers` maps message type to a function(message) that
 * returns the (possibly async) response; unhandled types get no response (undefined).
 */
function loadContent(hostname, handlers = {}, { body = true, beforeLoad = null } = {}) {
  const page = createPage(hostname);
  if (beforeLoad) beforeLoad(page); // the host page's own scripts, which ran before ours
  if (!body) page.document.body = null; // document_start: <body> does not exist yet
  const sent = [];
  const sandbox = {
    window: page.window,
    document: page.document,
    console: quiet,
    setTimeout,
    KeyboardEvent: MockEvent,
    InputEvent: MockEvent,
    chrome: {
      runtime: {
        getURL: (p) => `chrome-extension://id/${p}`,
        sendMessage: (message, callback) => {
          sent.push(message);
          Promise.resolve(handlers[message.type]?.(message)).then(callback);
        }
      }
    }
  };
  vm.createContext(sandbox);
  vm.runInContext(read('content.js'), sandbox);
  return Object.assign(page, { sent, ofType: (type) => sent.filter((m) => m.type === type) });
}

/** Runs background.js and returns `send(message, sender)` that resolves with the response. */
function loadBackground(fetchImpl, { timers = {} } = {}) {
  let listener;
  const sandbox = {
    console: quiet,
    URL,
    Date,
    AbortController,
    setTimeout: timers.setTimeout || setTimeout,
    clearTimeout: timers.clearTimeout || clearTimeout,
    fetch: fetchImpl,
    chrome: { runtime: { id: 'ext-id', onMessage: { addListener: (fn) => { listener = fn; } } } }
  };
  vm.createContext(sandbox);
  vm.runInContext(read('background.js'), sandbox);
  return {
    listener: () => listener,
    send: (message, sender = { id: 'ext-id' }) =>
      new Promise((resolve) => { listener(message, sender, resolve); })
  };
}

const deferred = () => {
  const d = {};
  d.promise = new Promise((resolve) => { d.resolve = resolve; });
  return d;
};

// Sets the text the way the page would show it, for both textareas and contenteditable divs.
function typeText(editor, text) {
  editor.value = editor.tagName === 'TEXTAREA' ? text : '';
  editor.innerText = text;
}

/** A composer (editor + send button inside a form/fieldset) laid out like the real site. */
function openSite(site, handlers, text = 'Gizli 12345678901', loadOptions = {}) {
  const host = { chatgpt: 'chatgpt.com', claude: 'claude.ai', gemini: 'gemini.google.com' }[site];
  const page = loadContent(host, handlers, loadOptions);
  const box = page.el(site === 'claude' ? 'fieldset' : 'form');
  const editor =
    site === 'chatgpt'
      ? page.el('textarea', { id: 'prompt-textarea', parent: box })
      : page.el('div', { cls: site === 'claude' ? 'ProseMirror' : 'ql-editor', attrs: { contenteditable: 'true' }, parent: box });
  typeText(editor, text);
  const attrs = { chatgpt: { 'data-testid': 'send-button' }, claude: { 'aria-label': 'Send Message' }, gemini: { 'aria-label': 'Send message' } }[site];
  const send = page.el('button', { attrs, parent: box });
  const pageClicks = []; // clicks that reached the host page, i.e. that were NOT held back
  send.addEventListener('click', (e) => pageClicks.push(e));
  return Object.assign(page, { box, editor, send, pageClicks });
}

const okJson = (body) => async () => ({ ok: true, status: 200, json: async () => body });

module.exports = { deferred, typeText, openSite, read, sleep, settle, createRunner, loadContent, loadBackground, okJson, EXT };
