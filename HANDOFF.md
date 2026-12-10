# Pathfinder Civil Services Academy — Master Project Handoff & Emergency Guide

If you are a new AI assistant or developer continuing this project after an account/chat limit, read this file first. Everything below is the exact, verified state of the project as of **2026-12-10**.

---

## 1. Live URLs & Credentials
- **Student & Director Learning App (PWA):** `https://app.pathfinder-csa.workers.dev`
  - **Director Stealth Panel:** Tap the Pathfinder (`PF`) logo in the top header (`#pf-logo-trigger`) -> Enter PIN (`2026` by default, changeable in Director Settings).
- **Marketing Website:** `https://site.pathfinder-csa.workers.dev`
- **Cloudflare Account:** `qalbem031@gmail.com` (Account ID: `0b297684e3acf9038cee72a732a6316a`)

---

## 2. Exact Project Files (`C:\Users\hp\pathfinder-academy-srinagar`)
- **Main App Frontend:** `C:\Users\hp\pathfinder-academy-srinagar\app.html`
  - Must be copied to `C:\Users\hp\pathfinder-academy-srinagar\cf-app\public\index.html` before deploying!
- **Backend Worker (API + Media Vault):** `C:\Users\hp\pathfinder-academy-srinagar\cf-app\src\index.js`
  - Auth/Razorpay helpers: `C:\Users\hp\pathfinder-academy-srinagar\cf-app\src\auth.js`
  - VAPID Push notifications: `C:\Users\hp\pathfinder-academy-srinagar\cf-app\src\push.js`
- **Service Worker & PWA Assets:** `C:\Users\hp\pathfinder-academy-srinagar\cf-app\public\sw.js`, `manifest.webmanifest`, `icon-192.png`, `icon-512.png`, `logo.png`
- **Wrangler Config:** `C:\Users\hp\pathfinder-academy-srinagar\cf-app\wrangler.jsonc`
  - Worker name: `app`
  - Bindings: `DB` (D1 `pathfinder_csa_db`), `MEDIA` (KV `1 GB`), `MEDIA_VAULT` (SQLite Durable Object `MediaVault` `5 GB`), `ASSETS` (`./public`)
- **Website Files:** `C:\Users\hp\pathfinder-academy-srinagar\index.html` (landing site repo/folder).

---

## 3. How to Edit & Deploy Updates (1-Command Deploy)
Whenever you edit `app.html` or `cf-app/src/index.js`, run these PowerShell commands:
```powershell
Copy-Item "C:\Users\hp\pathfinder-academy-srinagar\app.html" "C:\Users\hp\pathfinder-academy-srinagar\cf-app\public\index.html" -Force
Set-Location "C:\Users\hp\pathfinder-academy-srinagar\cf-app"
npx wrangler deploy
```
*(Note: If `wrangler` asks for auth on a new machine/session, run `npx wrangler login` once and click Allow in browser.)*

---

## 4. Current Implemented Features (Live)
- **Course Hierarchy:** `Course / Batch -> Subject -> Chapter -> (Lectures, Notes/PDFs, MCQ Test, Assignments, Notices)`
- **Media Storage (`6 GB` Free Vault + `0 MB` Link Mode):**
  - Direct upload up to `2.0 GB` per file (`5 MB` chunked upload to `MediaVault` DO / `MEDIA` KV with `206` Range seeking).
  - `0 MB` Link Mode: Google Drive (`/file/d/.../preview`) & YouTube Unlisted links play inline inside the app.
  - Auto vault cleanup when deleting a Lecture or PDF in Chapter view or Director Panel.
- **PDF Viewer:** Uses **PDF.js (`3.11.174`)** canvas rendering inside the app + forced `Content-Type: application/pdf` on `/api/media/*.pdf` + direct `Download / Save PDF` button.
- **Live Classes:** `1-Tap Create In-App Live Camera Room` (`VDO.Ninja`) with `Go Live` button (`?push=ROOM`) for Teacher Camera/Mic/Screen in Chrome and `?view=ROOM` inline viewer for students, plus YouTube Live inline support.
- **Payments:** Two-step Classplus-style sheet (`Pay Online` via Razorpay + `Scan QR to Pay` with Director QR upload + fee verification requests in Director Panel).
- **Tests & Alerts:** Full-screen MCQ Test with `00:00` count-up stopwatch timer + VAPID Web Push notifications.

---

## 5. Pending Phase 2 Items (After Director Payment Milestone)
1. **D1 Cloud Doubt Chat Sync:** Currently `sendChatMessage` in `app.html` saves to `localStorage` only; upgrade to D1 table + `/api/chats` so Director and students chat in real time.
2. **Play Store APK / AAB (TWA via Bubblewrap):**
   - App is already a valid HTTPS PWA (`https://app.pathfinder-csa.workers.dev/manifest.webmanifest`).
   - Use **PWABuilder** (`pwabuilder.com`) or **Bubblewrap CLI** (`npm i -g @bubblewrap/cli`) to wrap `https://app.pathfinder-csa.workers.dev` into an `.aab` Android App Bundle.
   - Add `/.well-known/assetlinks.json` in `cf-app/public/` with the Play Store app signing SHA-256 fingerprint so it opens full-screen with zero browser bar.
   - Upload `.aab` to Google Play Console (requires Director's $25 Google Play Developer account + ~7–14 days review).
3. **Unlimited Video Storage (R2) & SMS OTP:**
   - Enable Cloudflare R2 (requires card on Cloudflare, 10 GB free + $0.015/GB/mo, zero egress fee) and wire R2 presigned uploads in `cf-app/src/index.js`.
   - Connect MSG91 / Fast2SMS for phone OTP login.

---

## 6. Copy-Paste Prompt for Any New AI / Account
> "I am working on Pathfinder Civil Services Academy app & website in `C:\Users\hp\pathfinder-academy-srinagar`. Read `C:\Users\hp\pathfinder-academy-srinagar\HANDOFF.md` completely first. Keep all existing features safe, deploy changes to `https://app.pathfinder-csa.workers.dev` using `Copy-Item app.html -> cf-app/public/index.html` and `npx wrangler deploy`, and only report verified file paths and test outputs."
