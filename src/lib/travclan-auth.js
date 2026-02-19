/**
 * TravClan auth: get token and fetch with auto 401 retry.
 * Use only on the server (API routes, Server Actions).
 */

const TOKEN_TTL_MS = 22 * 60 * 60 * 1000; // 22 hours

let cachedToken = null;
let tokenExpiresAt = null;

function clearToken() {
  cachedToken = null;
  tokenExpiresAt = null;
}

function getAuthConfig() {
  const baseUrl = process.env.TRAVCLAN_AUTH_BASE_URL;
  const merchantId = process.env.TRAVCLAN_MERCHANT_ID;
  const userId = process.env.TRAVCLAN_USER_ID;
  const apiKey = process.env.TRAVCLAN_API_KEY;

  if (!baseUrl || !merchantId || !userId || !apiKey) {
    const missing = [
      !baseUrl && "TRAVCLAN_AUTH_BASE_URL",
      !merchantId && "TRAVCLAN_MERCHANT_ID",
      !userId && "TRAVCLAN_USER_ID",
      !apiKey && "TRAVCLAN_API_KEY",
    ].filter(Boolean);
    throw new Error(
      `TravClan auth missing env: ${missing.join(", ")}. Add them in .env.local`
    );
  }

  return { baseUrl, merchantId, userId, apiKey };
}

/**
 * Returns a valid TravClan access token. Uses cached token if still valid (22h);
 * otherwise calls TravClan auth API and caches the new token.
 * @returns {Promise<string>} Access token
 */
export async function getToken() {
  const now = Date.now();
  if (cachedToken && tokenExpiresAt != null && tokenExpiresAt > now) {
    return cachedToken;
  }

  clearToken();
  const { baseUrl, merchantId, userId, apiKey } = getAuthConfig();
  const url = `${baseUrl.replace(/\/$/, "")}/authentication/internal/service/login`;

  const res = await fetch(url, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      merchant_id: merchantId,
      user_id: userId,
      api_key: apiKey,
    }),
  });

  if (!res.ok) {
    const text = await res.text();
    throw new Error(
      `TravClan auth failed (${res.status}): ${text || res.statusText}`
    );
  }

  const data = await res.json();
  const accessToken = data?.AccessToken;

  if (!accessToken || typeof accessToken !== "string") {
    throw new Error("TravClan auth response missing AccessToken");
  }

  cachedToken = accessToken;
  tokenExpiresAt = now + TOKEN_TTL_MS;
  return accessToken;
}

/**
 * Fetch with TravClan Bearer token. On 401, clears token, gets a new one, retries once.
 * @param {string} url - Full URL to request
 * @param {RequestInit} [options] - fetch options (method, body, headers, etc.)
 * @returns {Promise<Response>}
 */
export async function fetchWithTravClanAuth(url, options = {}) {
  const token = await getToken();
  const headers = new Headers(options.headers);
  headers.set("Authorization", `Bearer ${token}`);
  if (!headers.has("Content-Type")) {
    headers.set("Content-Type", "application/json");
  }

  let res = await fetch(url, { ...options, headers });

  if (res.status === 401) {
    clearToken();
    const newToken = await getToken();
    const retryHeaders = new Headers(options.headers);
    retryHeaders.set("Authorization", `Bearer ${newToken}`);
    if (!retryHeaders.has("Content-Type")) {
      retryHeaders.set("Content-Type", "application/json");
    }
    res = await fetch(url, { ...options, headers: retryHeaders });
  }

  return res;
}
