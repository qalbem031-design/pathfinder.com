# Pathfinder Civil Services Academy — Website + App + Cloudflare Backend

Complete repository for **Pathfinder Civil Services Academy (Srinagar)**.

## Project Structure
- `index.html` — Main Marketing Website (for GitHub Pages / `site.pathfinder-csa.workers.dev`)
- `app.html` — Student & Director PWA Learning App (source of truth for `cf-app/public/index.html`)
- `HANDOFF.md` — Full project documentation & operations guide
- `cf-app/` — Cloudflare Worker Backend + PWA Assets (`https://app.pathfinder-csa.workers.dev`)
  - `src/index.js` — Main API & `MediaVault` Durable Object
  - `src/auth.js` — Student auth, session & Razorpay verification helpers
  - `src/push.js` — VAPID Web Push notification engine
  - `public/` — Synced `index.html`, `sw.js`, `manifest.webmanifest`, icons
  - `wrangler.jsonc` — Cloudflare Worker, D1, KV, and Durable Object bindings

## Going Live
1. **Marketing Website (GitHub Pages):**
   - Upload/push this repository to GitHub -> **Settings -> Pages -> Deploy from branch (`main` / `(root)`)**.
   - `index.html` goes live immediately and its App/Portal buttons connect to `https://app.pathfinder-csa.workers.dev`.
2. **App + Backend (Cloudflare Workers):**
   - Already configured in `cf-app/wrangler.jsonc`.
   - Manual deploy:
     ```powershell
     Copy-Item app.html cf-app/public/index.html -Force
     cd cf-app
     npx wrangler deploy
     ```
   - Or add `CLOUDFLARE_API_TOKEN` and `CLOUDFLARE_ACCOUNT_ID` (`0b297684e3acf9038cee72a732a6316a`) in GitHub **Settings -> Secrets and variables -> Actions** for automatic deployment via `.github/workflows/deploy.yml`.