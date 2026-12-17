/**
 * ThreatPoint IP Reputation — Cloudflare Worker
 *
 * Edge-level IP Reputation, Tor/VPN Defense & Geo-Access Governance.
 * Works in front of any origin (Squarespace, WordPress, Webflow, Shopify, custom servers).
 */

const DEFAULT_API_ENDPOINT = 'https://verifyb.threatpoint.co.uk/api/v1/resources/';

const STATIC_EXTENSIONS = new Set([
	'css', 'js', 'mjs', 'map',
	'png', 'jpg', 'jpeg', 'gif', 'webp', 'avif', 'svg', 'ico',
	'woff', 'woff2', 'ttf', 'otf', 'eot',
	'mp4', 'webm', 'mp3', 'wav', 'pdf', 'zip', 'xml', 'txt',
]);

export default {
	/**
	 * @param {Request} request
	 * @param {Record<string, string>} env
	 * @param {ExecutionContext} ctx
	 * @returns {Promise<Response>}
	 */
	async fetch(request, env, ctx) {
		// Always fail-open if an unexpected runtime error occurs in the Worker.
		ctx.passThroughOnException();

		const apiKey = (env.THREATPOINT_API_KEY || '').trim();
		if (!apiKey || env.ENABLED === 'false') {
			return fetch(request);
		}

		// Only inspect GET/HEAD/POST requests; skip static assets to save API quota.
		const url = new URL(request.url);
		if (isStaticAsset(url.pathname)) {
			return fetch(request);
		}

		// Optional: restrict inspection to specific URL substrings (e.g. "/login,/checkout").
		const pagesToCheck = parseCsvLower(env.PAGES_TO_CHECK);
		if (pagesToCheck.length > 0) {
			const pathLower = url.pathname.toLowerCase();
			const matched = pagesToCheck.some((slug) => pathLower.includes(slug));
			if (!matched) {
				return fetch(request);
			}
		}

		// Optional: bypass for allowed search/monitoring bots before spending an API credit.
		if (isEnabled(env.ALLOW_BOTS, false)) {
			const allowedBots = parseCsvLower(
				env.ALLOWED_BOTS_LIST || 'googlebot, bingbot, duckduckbot'
			);
			const ua = (request.headers.get('User-Agent') || '').toLowerCase();
			if (ua && allowedBots.some((bot) => ua.includes(bot))) {
				return fetch(request);
			}
		}

		// Free edge geo-check via Cloudflare's `request.cf.country` (costs 0 API credits).
		const cfCountry = ((request.cf && request.cf.country) || '').toUpperCase();
		const geoBlock = checkCountryPolicy(cfCountry, env);
		if (geoBlock) {
			return buildBlockResponse(geoBlock, env);
		}

		const clientIp =
			request.headers.get('CF-Connecting-IP') ||
			request.headers.get('X-Forwarded-For')?.split(',')[0]?.trim() ||
			'';

		if (!clientIp) {
			return fetch(request);
		}

		const data = await getIpReputation(clientIp, apiKey, env, ctx);
		if (!data) {
			// Fail-open on API timeout or error so the origin site stays online.
			return fetch(request);
		}

		const verdict = decideIpAction(data, env);
		if (verdict.shouldBlock) {
			return buildBlockResponse(verdict.reason, env);
		}

		return fetch(request);
	},
};

/**
 * Check whether the URL path points to a static asset.
 *
 * @param {string} pathname
 * @returns {boolean}
 */
function isStaticAsset(pathname) {
	const lastSegment = pathname.split('/').pop() || '';
	const dotIndex = lastSegment.lastIndexOf('.');
	if (dotIndex === -1) {
		return false;
	}
	const ext = lastSegment.slice(dotIndex + 1).toLowerCase();
	return STATIC_EXTENSIONS.has(ext);
}

/**
 * Parse a comma-separated environment variable into trimmed lowercase items.
 *
 * @param {string | undefined} raw
 * @returns {string[]}
 */
function parseCsvLower(raw) {
	if (!raw) return [];
	return raw
		.split(',')
		.map((s) => s.trim().toLowerCase())
		.filter(Boolean);
}

/**
 * Parse a comma-separated environment variable into trimmed uppercase items.
 *
 * @param {string | undefined} raw
 * @returns {string[]}
 */
function parseCsvUpper(raw) {
	if (!raw) return [];
	return raw
		.split(',')
		.map((s) => s.trim().toUpperCase())
		.filter(Boolean);
}

/**
 * Interpret boolean-like env flags ("1", "true", "yes").
 *
 * @param {string | undefined} val
 * @param {boolean} defaultVal
 * @returns {boolean}
 */
function isEnabled(val, defaultVal) {
	if (val === undefined || val === '') return defaultVal;
	const normalized = String(val).trim().toLowerCase();
	return normalized === '1' || normalized === 'true' || normalized === 'yes';
}

/**
 * Evaluate country blacklist and whitelist policies.
 *
 * @param {string} countryCode
 * @param {Record<string, string>} env
 * @returns {string | null} Block reason or null if allowed.
 */
function checkCountryPolicy(countryCode, env) {
	if (!countryCode) return null;

	const blacklist = parseCsvUpper(env.BLACKLIST_COUNTRIES);
	if (blacklist.length > 0 && blacklist.includes(countryCode)) {
		return `Blacklisted Country (${countryCode})`;
	}

	const whitelist = parseCsvUpper(env.WHITELIST_COUNTRIES);
	if (whitelist.length > 0 && !whitelist.includes(countryCode)) {
		return `Non-Whitelisted Country (${countryCode})`;
	}

	return null;
}

/**
 * Query ThreatPoint IP Reputation API with Cloudflare edge caching and timeout.
 *
 * @param {string} ip
 * @param {string} apiKey
 * @param {Record<string, string>} env
 * @param {ExecutionContext} ctx
 * @returns {Promise<Record<string, any> | null>}
 */
async function getIpReputation(ip, apiKey, env, ctx) {
	const cacheTtl = Math.max(0, Number.parseInt(env.CACHE_TTL_SECONDS || '3600', 10) || 0);
	const cache = caches.default;
	const cacheKey = new Request(
		`https://tp-iprep-cache.internal/v1/ip?ip=${encodeURIComponent(ip)}`,
		{ method: 'GET' }
	);

	if (cacheTtl > 0) {
		const cached = await cache.match(cacheKey);
		if (cached) {
			try {
				return await cached.json();
			} catch {
				// Ignore malformed cache entry and re-fetch.
			}
		}
	}

	const baseUrl = (env.TP_API_ENDPOINT || DEFAULT_API_ENDPOINT).replace(/\/+$/, '') + '/';
	const requestUrl = `${baseUrl}ip?ipaddress=${encodeURIComponent(ip)}&iptoname=y&ipwhois=y`;
	const timeoutMs = Math.max(500, Number.parseInt(env.API_TIMEOUT_MS || '5000', 10) || 5000);

	const controller = new AbortController();
	const timer = setTimeout(() => controller.abort(), timeoutMs);

	try {
		const resp = await fetch(requestUrl, {
			method: 'GET',
			headers: {
				'X-Api-Key': apiKey,
				Accept: 'application/json',
			},
			signal: controller.signal,
		});

		if (!resp.ok) {
			const errText = await resp.text().catch(() => '');
			console.warn('[TP-IPRep] API non-OK:', resp.status, ip, errText.slice(0, 150));
			return null;
		}

		const data = await resp.json();
		console.log('[TP-IPRep] Evaluated:', ip, 'risk=', data?.risk, 'country=', data?.country_code);
		if (data && cacheTtl > 0) {
			const cacheResp = new Response(JSON.stringify(data), {
				headers: {
					'Content-Type': 'application/json',
					'Cache-Control': `public, max-age=${cacheTtl}`,
				},
			});
			ctx.waitUntil(cache.put(cacheKey, cacheResp));
		}

		return data;
	} catch (err) {
		console.warn('[TP-IPRep] API fetch failed/timeout:', ip, err?.message || err);
		return null;
	} finally {
		clearTimeout(timer);
	}
}

/**
 * Evaluate ThreatPoint API response against Tor, VPN, Risk Threshold, and Country policies.
 *
 * @param {Record<string, any>} data
 * @param {Record<string, string>} env
 * @returns {{ shouldBlock: boolean, reason: string }}
 */
function decideIpAction(data, env) {
	const risk = String(data.risk || '');
	const riskLower = risk.toLowerCase();
	const country = String(data.country_code || '').toUpperCase();

	if (isEnabled(env.REJECT_TOR, true) && (riskLower.includes('tor') || data.tor === true || data.is_tor === true)) {
		return { shouldBlock: true, reason: 'TOR Exit Node Access Attempt' };
	}

	if (isEnabled(env.REJECT_VPN, false) && riskLower.includes('vpn')) {
		return { shouldBlock: true, reason: 'Anonymizer VPN / Proxy Access Attempt' };
	}

	const threshold = ['1', '2', '3'].includes(String(env.RISK_THRESHOLD || '1'))
		? String(env.RISK_THRESHOLD || '1')
		: '1';

	if (threshold === '1' && riskLower.includes('high')) {
		return { shouldBlock: true, reason: 'High Risk IP Reputation' };
	}
	if (threshold === '2' && (riskLower.includes('high') || riskLower.includes('consider'))) {
		return { shouldBlock: true, reason: 'Elevated (Consider/High) Risk IP Reputation' };
	}
	if (
		threshold === '3' &&
		(riskLower.includes('high') || riskLower.includes('consider') || riskLower.includes('low'))
	) {
		return { shouldBlock: true, reason: 'Flagged IP Reputation' };
	}

	const geoBlock = checkCountryPolicy(country, env);
	if (geoBlock) {
		return { shouldBlock: true, reason: geoBlock };
	}

	return { shouldBlock: false, reason: '' };
}

/**
 * Return either a 302 redirect or a branded 403 HTML response.
 *
 * @param {string} reason
 * @param {Record<string, string>} env
 * @returns {Response}
 */
function buildBlockResponse(reason, env) {
	const redirectUrl = (env.REDIRECT_URL || '').trim();
	if (redirectUrl) {
		return Response.redirect(redirectUrl, 302);
	}

	const safeReason = escapeHtml(reason);
	const html = `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Access Denied — ThreatPoint</title>
<style>
  body { margin: 0; font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; background: #0f172a; color: #f8fafc; display: flex; align-items: center; justify-content: center; min-height: 100vh; }
  .card { max-width: 480px; width: 90%; background: #1e293b; border: 1px solid #334155; border-radius: 12px; padding: 32px; box-shadow: 0 20px 40px rgba(0,0,0,0.4); text-align: center; }
  h1 { margin: 0 0 12px; font-size: 22px; color: #f87171; }
  p { margin: 0 0 16px; line-height: 1.5; color: #cbd5e1; font-size: 15px; }
  .reason { display: inline-block; background: #0f172a; border: 1px solid #334155; padding: 6px 12px; border-radius: 6px; font-family: monospace; font-size: 13px; color: #94a3b8; }
</style>
</head>
<body>
  <div class="card">
    <h1>Access Denied</h1>
    <p>Your request was blocked by the site's security policy.</p>
    <div class="reason">${safeReason}</div>
  </div>
</body>
</html>`;

	return new Response(html, {
		status: 403,
		headers: {
			'Content-Type': 'text/html; charset=utf-8',
			'Cache-Control': 'no-store',
		},
	});
}

/**
 * Escape HTML special characters for safe rendering.
 *
 * @param {string} str
 * @returns {string}
 */
function escapeHtml(str) {
	return str
		.replace(/&/g, '&amp;')
		.replace(/</g, '&lt;')
		.replace(/>/g, '&gt;')
		.replace(/"/g, '&quot;')
		.replace(/'/g, '&#39;');
}
