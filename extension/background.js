/**
 * PromptSafe - Service Worker (Manifest V3)
 * Talks to the DLP backend on behalf of the content script.
 * Any backend failure (error, timeout, bad JSON) is reported as a fail-closed BLOCK.
 */

const API_BASE_URL = 'http://127.0.0.1:8000';
const TIMEOUT_MS = 5000;

const FAIL_CLOSED = {
  action: 'BLOCK',
  blocked: true,
  reason: 'SERVICE_UNAVAILABLE',
  risk_score: 1.0,
  violations: [
    { type: 'SERVICE_UNAVAILABLE', value_masked: 'Backend Offline', confidence: 'HIGH', context_keywords: [] }
  ],
  redacted_prompt: null,
  error: 'Yerel DLP analiz servisi (127.0.0.1:8000) çevrimdışı. Fail-closed politikası gereği gönderim engellendi.'
};

// The backend answered but refused the prompt (too large / invalid): not an outage.
const REJECTED = {
  action: 'BLOCK',
  blocked: true,
  reason: 'REJECTED',
  risk_score: 1.0,
  violations: [],
  redacted_prompt: null,
  error: 'Prompt analiz servisi tarafından reddedildi (Fail-closed).'
};

/** POSTs JSON to the backend; rejects on HTTP errors (err.status set) and after TIMEOUT_MS. */
async function post(path, body) {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), TIMEOUT_MS);
  try {
    const res = await fetch(`${API_BASE_URL}${path}`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'X-PromptSafe-Client': 'extension' },
      body: JSON.stringify(body),
      signal: controller.signal
    });
    if (!res.ok) throw Object.assign(new Error(`HTTP ${res.status}: ${res.statusText}`), { status: res.status });
    return await res.json();
  } finally {
    clearTimeout(timer);
  }
}

async function checkPrompt(request, sender) {
  try {
    const data = await post('/api/analyze', {
      prompt: request.prompt || '',
      site: request.site || (sender.tab?.url ? new URL(sender.tab.url).hostname : 'unknown'),
      timestamp: request.timestamp || new Date().toISOString()
    });
    return {
      success: true,
      data: {
        // Fail closed: anything other than an explicit `blocked: false` counts as blocked.
        action: data.blocked !== false ? 'BLOCK' : 'ALLOW',
        blocked: data.blocked !== false,
        risk_score: data.risk_score,
        violations: data.violations || [],
        redacted_prompt: data.redacted_prompt || null
      }
    };
  } catch (err) {
    if (err.status === 413 || err.status === 422) {
      console.error('[PromptSafe] DLP backend rejected the prompt, failing closed:', err);
      return { success: false, data: REJECTED };
    }
    console.error('[PromptSafe] DLP backend unreachable, failing closed:', err);
    return { success: false, data: FAIL_CLOSED };
  }
}

async function logIncident(request) {
  const incident = request.data || {};
  try {
    // The raw prompt is never forwarded: only the audit fields below.
    const data = await post('/api/log', {
      site: incident.site || 'unknown',
      action: incident.action || 'BLOCKED',
      risk_score: typeof incident.risk_score === 'number' ? incident.risk_score : 0.0,
      violations: (incident.violations || []).map((v) => ({
        type: v.type,
        value_masked: v.value_masked,
        confidence: v.confidence,
        context_keywords: v.context_keywords || []
      })),
      justification: incident.justification || null,
      redacted_prompt: incident.redacted_prompt || null,
      timestamp: incident.timestamp || new Date().toISOString()
    });
    return { success: true, data };
  } catch (err) {
    console.error('[PromptSafe] Failed to log incident:', err);
    return { success: false, error: String(err) };
  }
}

const HANDLERS = { CHECK_PROMPT: checkPrompt, LOG_INCIDENT: logIncident };

chrome.runtime.onMessage.addListener((request, sender, sendResponse) => {
  // Only our own extension contexts (content scripts) may talk to the backend through us.
  if (sender.id !== chrome.runtime.id || !request || !Object.hasOwn(HANDLERS, request.type)) {
    sendResponse({ success: false, error: 'Rejected message' });
    return false;
  }
  HANDLERS[request.type](request, sender).then(sendResponse);
  return true; // async response
});
