# Manual Browser Test Checklist

> **UNVERIFIED: not yet run by the owner.**
> Every row below is an open question. No row has been run in a real browser. The automated tests use a simulated DOM only, so they say nothing about how ChatGPT, Claude or Gemini behave today. Do not treat the "Expected" column as a result: it is what the current code is meant to do.

How to use this file: run each row, then fill in the **Result** (PASS / FAIL / notes), **Date** and **Browser version** columns. Keep failures in the table; open an issue for each one.

## Setup

1. Start the backend (from the repository root, with the virtual environment active):
   ```bash
   python -m uvicorn main:app --app-dir backend --host 127.0.0.1 --port 8000
   ```
2. Check it is up:
   ```bash
   curl -H "X-PromptSafe-Client: extension" http://127.0.0.1:8000/api/health
   ```
   It should answer `{"status":"ok","version":"..."}`.
3. Load the extension: open `chrome://extensions`, turn on **Developer mode**, click **Load unpacked**, select the `extension/` folder. After any code change, click the reload icon on the PromptSafe card and reload the AI site tab.
4. Log in to the site under test in a normal tab (use a test account).
5. Test prompt (synthetic values only, never real data):
   ```text
   TCKN: 10000000146
   Kredi kart numarası: 4532 0151 1283 0366
   ```
   A clean prompt is any text without numbers, for example `Merhaba, bugün hava nasıl?`.
6. Open [http://localhost:8000/dashboard](http://localhost:8000/dashboard) to check the audit records. It does not refresh itself: press Refresh after each action.
7. Write down the browser name and version (`chrome://version`) for the last column.

## ChatGPT (chatgpt.com)

| # | Steps | Expected | Result | Date | Browser version |
|---|-------|----------|--------|------|-----------------|
| C1 | Type the test prompt in the composer. Press **Enter**. | The prompt is not sent. The "Güvenlik Uyarısı (DLP)" modal appears with a TCKN and a card finding. | | | |
| C2 | Type the test prompt. Click the **send button** with the mouse. | Same modal as C1; nothing is sent. | | | |
| C3 | Type the clean prompt. Press **Enter**, then repeat with the send button. | No modal. The message is sent once each time (no double send, no lost message). | | | |
| C4 | Trigger the modal (C1). Click **Maskele ve Gönder**. | The composer text is replaced with the masked text (`[GİZLİ_TCKN]`, `[GİZLİ_KART]`), the masked message is sent, and the original numbers never appear in the chat. The dashboard shows a `REDACTED` record. | | | |
| C5 | Trigger the modal. Click **Gerekçe ile Gönder**, type fewer than 10 characters, click **Onayla ve Gönder**; then type 10 or more characters and click again. | The first attempt shows the "en az 10 karakter" error and sends nothing. The second attempt sends the original text. Dashboard shows a `JUSTIFIED` record. | | | |
| C6 | Trigger the modal. Click **İptal**. | The modal closes, the composer text is unchanged, nothing is sent. Dashboard shows a `CANCELLED` record. | | | |
| C7 | Repeat C4 with a multi-line prompt and compare the sent message with the masked preview in the modal. | The composer accepts the text written by `execCommand('insertText')` (the plain `<textarea>` path may apply here instead) and the sent message equals the preview, line breaks included. | | | |

## Claude (claude.ai)

| # | Steps | Expected | Result | Date | Browser version |
|---|-------|----------|--------|------|-----------------|
| L1 | Type the test prompt in the composer. Press **Enter**. | The prompt is not sent. The modal appears with a TCKN and a card finding. | | | |
| L2 | Type the test prompt. Click the **send button** with the mouse (UI language English). | Same modal as L1; nothing is sent. | | | |
| L3 | Type the clean prompt. Press **Enter**, then repeat with the send button. | No modal. The message is sent once each time. | | | |
| L4 | Trigger the modal. Click **Maskele ve Gönder**. | The composer (ProseMirror) shows the masked text and it is sent. Original numbers never appear in the chat. Dashboard shows a `REDACTED` record. | | | |
| L5 | Trigger the modal. Click **Gerekçe ile Gönder** and complete it with a justification of 10 or more characters. | The original text is sent. Dashboard shows a `JUSTIFIED` record. | | | |
| L6 | Trigger the modal. Click **İptal**. | The modal closes, the text stays, nothing is sent. Dashboard shows a `CANCELLED` record. | | | |
| L7 | Redact (L4) a multi-line prompt and look at the composer content. | `execCommand('insertText')` produces the masked text in the ProseMirror editor and the site registers it (the send button is enabled, the masked text is what gets sent). Note if the HTML fallback was needed. | | | |

## Gemini (gemini.google.com)

| # | Steps | Expected | Result | Date | Browser version |
|---|-------|----------|--------|------|-----------------|
| G1 | Type the test prompt in the composer. Press **Enter**. | The prompt is not sent. The modal appears with a TCKN and a card finding. | | | |
| G2 | Type the test prompt. Click the **send button** with the mouse. | Same modal as G1; nothing is sent. | | | |
| G3 | Type the clean prompt. Press **Enter**, then repeat with the send button. | No modal. The message is sent once each time. | | | |
| G4 | Trigger the modal. Click **Maskele ve Gönder**. | The composer (Quill) shows the masked text and it is sent. Original numbers never appear in the chat. Dashboard shows a `REDACTED` record. | | | |
| G5 | Trigger the modal. Click **Gerekçe ile Gönder** and complete it with a justification of 10 or more characters. | The original text is sent. Dashboard shows a `JUSTIFIED` record. | | | |
| G6 | Trigger the modal. Click **İptal**. | The modal closes, the text stays, nothing is sent. Dashboard shows a `CANCELLED` record. | | | |
| G7 | Redact (G4) a multi-line prompt and look at the composer content. | `execCommand('insertText')` produces the masked text in the Quill editor and the site registers it. Note if the HTML fallback was needed. | | | |

## General

| # | Steps | Expected | Result | Date | Browser version |
|---|-------|----------|--------|------|-----------------|
| X1 Backend down | Stop the backend (Ctrl+C). On any of the three sites type any text and press Enter, then try the send button. | The prompt is not sent. The offline modal "DLP Servis Bağlantı Hatası (Fail-Closed)" appears with only a **Kapat** button. No send or bypass button. Restart the backend: the next prompt works again without reloading the page. | | | |
| X2 Service worker cold start | In `chrome://extensions` open the PromptSafe "service worker" link (DevTools) and note it is running. Close DevTools and leave the browser idle until the worker stops (about 30 seconds; the card shows "inactive"). Then send the test prompt. | The worker wakes up, the modal appears normally. No "Rejected message" and no hang. Repeat with a clean prompt: it sends. | | | |
| X3 5 s timeout | Stop the backend, then start a listener that accepts connections but never answers: `python -c "import socket,time; s=socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); s.bind(('127.0.0.1',8000)); s.listen(); time.sleep(600)"`. Send any prompt and time it. | After about 5 seconds the offline modal (as in X1) appears. Nothing is sent. Stop the listener afterwards. | | | |
| X4 Modal keyboard and focus | Trigger the modal. Without using the mouse, press Tab, Shift+Tab, Enter and Esc. Click **Gerekçe ile Gönder** and check where the focus lands. | Record what happens. The code focuses only the justification field when it expands; it adds no focus trap and no Esc handler, so Tab may move to the page behind and Enter may act on the page. Note whether anything can be sent without choosing a modal action. | | | |
| X5 SPA navigation | On each site: send a clean prompt, then start a new chat and open an older chat from the sidebar (no full page reload). Type the test prompt in each. | The modal still appears on every chat without reloading the tab. The send button of the current chat is the one being clicked after approval. | | | |
| X6 Message edit | On ChatGPT and Claude: edit a previous user message and submit the edit with the test prompt text. | Documented limitation: the edit flow is not inspected. Record whether the edit is sent unchecked, and whether any wrong modal or a double send happens. | | | |
| X7 Turkish UI label | Switch each site's UI language to Turkish (Gemini: also check its send button label). Type the test prompt and click the **send button** with the mouse. Repeat with Enter. | Enter always opens the modal. Mouse click: Gemini matches `aria-label` containing "Gönder"; ChatGPT matches its listed selectors; Claude matches only the English label "Send message", so a Turkish Claude UI may let clicks through. Record exactly which sites let the click through. | | | |
| X8 Modal text in Turkish and English UI | Open the modal on a site set to English and on one set to Turkish. | Modal labels are always Turkish ("İptal", "Gerekçe ile Gönder", "Maskele ve Gönder"), independent of the site language. They render correctly (no broken characters) and the modal is not styled by the host page. | | | |

## After a run

- Replace the UNVERIFIED banner only when every row has a result and a date, and say who ran it.
- File an issue for each FAIL. Link it in the Result cell.
