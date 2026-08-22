/**
 * GenAI Prompt Guard - Service Worker & DLP Broker (Manifest V3)
 * Provides centralized API communication, fail-closed fallback,
 * incident logging, and policy management.
 */

const API_BASE_URL = 'http://localhost:8000';

// Initialize and sync policies on install and startup
chrome.runtime.onInstalled.addListener(() => {
  console.log('[PromptGuard] Extension installed/updated.');
  syncPolicies();
});

chrome.runtime.onStartup.addListener(() => {
  console.log('[PromptGuard] Browser started.');
  syncPolicies();
});

/**
 * Synchronizes DLP policies from the backend and caches in local storage.
 */
async function syncPolicies() {
  try {
    const res = await fetch(`${API_BASE_URL}/api/policies`);
    if (res.ok) {
      const policies = await res.json();
      await chrome.storage.local.set({ pgrd_policies: policies });
      console.log('[PromptGuard] Policies synced successfully:', policies);
    }
  } catch (err) {
    console.warn('[PromptGuard] Policy sync deferred (backend may be starting):', err.message);
  }
}

/**
 * Centralized Message Broker
 */
chrome.runtime.onMessage.addListener((request, sender, sendResponse) => {
  if (!request || !request.type) {
    sendResponse({ success: false, error: 'Invalid message request' });
    return false;
  }

  // Handler: CHECK_PROMPT
  if (request.type === 'CHECK_PROMPT') {
    const payload = {
      prompt: request.prompt || '',
      site: request.site || (sender.tab?.url ? new URL(sender.tab.url).hostname : 'unknown'),
      timestamp: request.timestamp || new Date().toISOString()
    };

    fetch(`${API_BASE_URL}/api/analyze`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(payload)
    })
      .then(async (res) => {
        if (!res.ok) {
          throw new Error(`HTTP ${res.status}: ${res.statusText}`);
        }
        const data = await res.json();
        sendResponse({
          success: true,
          data: {
            action: data.blocked ? 'BLOCK' : 'ALLOW',
            blocked: data.blocked,
            risk_score: data.risk_score,
            violations: data.violations || [],
            redacted_prompt: data.redacted_prompt || null
          }
        });
      })
      .catch((err) => {
        console.error('[PromptGuard] DLP Engine connection failed. Activating Fail-Closed defense:', err);
        // Fail-Closed Fallback Security Protocol
        sendResponse({
          success: false,
          data: {
            action: 'BLOCK',
            blocked: true,
            reason: 'SERVICE_UNAVAILABLE',
            risk_score: 1.0,
            violations: [
              {
                type: 'SERVICE_UNAVAILABLE',
                value_masked: 'Backend Offline',
                confidence: 'HIGH',
                context_keywords: []
              }
            ],
            redacted_prompt: null,
            error: 'Yerel DLP analiz servisi (localhost:8000) çevrimdışı. Fail-closed politikası gereği gönderim engellendi.'
          }
        });
      });
    return true; // Keep channel open for async response
  }

  // Handler: LOG_INCIDENT
  if (request.type === 'LOG_INCIDENT') {
    const rawData = request.data || request.incidentData || {};
    const payload = {
      site: rawData.site || 'unknown',
      original_prompt: rawData.original_prompt || '',
      violations: rawData.violations || [],
      risk_score: typeof rawData.risk_score === 'number' ? rawData.risk_score : 0.0,
      action: rawData.action || 'BLOCKED',
      justification: rawData.justification || null,
      redacted_prompt: rawData.redacted_prompt || null,
      timestamp: rawData.timestamp || new Date().toISOString()
    };

    fetch(`${API_BASE_URL}/api/log`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(payload)
    })
      .then(async (res) => {
        if (!res.ok) {
          throw new Error(`HTTP ${res.status}: ${res.statusText}`);
        }
        const data = await res.json();
        sendResponse({ success: true, data });
      })
      .catch((err) => {
        console.error('[PromptGuard] Failed to log incident to audit backend:', err);
        sendResponse({ success: false, error: err.toString() });
      });
    return true;
  }

  // Handler: HEALTH_CHECK
  if (request.type === 'HEALTH_CHECK') {
    fetch(`${API_BASE_URL}/api/health`)
      .then(async (res) => {
        if (!res.ok) throw new Error(`HTTP ${res.status}`);
        const data = await res.json();
        sendResponse({ ok: true, status: data.status, version: data.version });
      })
      .catch((err) => {
        sendResponse({ ok: false, status: 'offline', error: err.toString() });
      });
    return true;
  }

  // Handler: GET_POLICIES
  if (request.type === 'GET_POLICIES') {
    fetch(`${API_BASE_URL}/api/policies`)
      .then(async (res) => {
        if (!res.ok) throw new Error(`HTTP ${res.status}`);
        const policies = await res.json();
        chrome.storage.local.set({ pgrd_policies: policies });
        sendResponse({ success: true, policies });
      })
      .catch(async (err) => {
        const cached = await chrome.storage.local.get('pgrd_policies');
        sendResponse({
          success: !!cached.pgrd_policies,
          policies: cached.pgrd_policies || null,
          cached: true,
          error: err.toString()
        });
      });
    return true;
  }

  return false;
});

