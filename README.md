# ThreatPoint IP Reputation — Cloudflare Worker

Edge-level IP reputation, Tor/VPN blocking, and geo-access governance powered by ThreatPoint. Works in front of **any** hosting platform (Squarespace, WordPress, Webflow, Shopify, custom origins) via Cloudflare.

[![Deploy to Cloudflare](https://deploy.workers.cloudflare.com/button)](https://deploy.workers.cloudflare.com/?url=https://github.com/ThreatpointUK/threatpoint-ip-reputation-worker)

## Features
- **Zero origin changes:** Runs at Cloudflare's edge before requests reach your server or Squarespace.
- **Free edge geo-blocking:** Evaluates `BLACKLIST_COUNTRIES` and `WHITELIST_COUNTRIES` using Cloudflare's `request.cf.country` before spending a ThreatPoint API credit.
- **Quota-friendly:** Skips static assets (`.css`, `.js`, images, fonts) and caches ThreatPoint IP verdicts at the edge (`CACHE_TTL_SECONDS`, default `3600`s).
- **Fail-open safety:** Uses `ctx.passThroughOnException()` and a `2500ms` API timeout so your site never goes down if the API is unreachable.

## Deployment (CLI)

1. Install Wrangler (if not already installed):
   ```bash
   npm install -g wrangler
   ```
2. Authenticate with your Cloudflare account:
   ```bash
   wrangler login
   ```
3. Set your ThreatPoint API key as an encrypted secret:
   ```bash
   wrangler secret put THREATPOINT_API_KEY
   ```
4. Deploy the Worker:
   ```bash
   wrangler deploy
   ```
5. In the **Cloudflare Dashboard**, go to your domain → **Workers Routes** → **Add route**:
   - Route: `*yourdomain.com/*`
   - Worker: `threatpoint-ip-reputation`

## Deployment (No-CLI / Dashboard)
1. In the Cloudflare Dashboard, go to **Workers & Pages** → **Create** → **Create Worker**.
2. Paste the contents of `src/index.js` and deploy.
3. Under **Settings → Variables and Secrets**, add `THREATPOINT_API_KEY` as a **Secret**, plus any optional variables from `wrangler.toml`.
4. Attach the Worker to `*yourdomain.com/*` under **Workers Routes**.

## Squarespace Note
Wait for Squarespace to issue its SSL certificate on your custom domain first, then enable Cloudflare's orange-cloud proxy on your DNS records with Cloudflare SSL/TLS mode set to **Full (Strict)**.
# threatpoint-ip-reputation-worker

## API Key required
Email api@threatpoint.co.uk to request an api key. Volumes dictate pricing.
