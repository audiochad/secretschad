const API = /^\/(v1\/|oauth\/|\.well-known\/(secrets-server|openid-configuration|oauth-authorization-server|oauth-protected-resource)(\/|$))/;
const JSON_TYPE = /^application\/([a-z0-9.+-]+\+)?json\s*(;|$)/i;
const KEEP = new Set([
  "content-type", "cache-control", "dpop-nonce", "www-authenticate", "x-request-id", "location", "retry-after",
  "vary", "access-control-allow-origin", "access-control-allow-methods", "access-control-allow-headers",
  "access-control-expose-headers", "access-control-max-age", "access-control-allow-credentials",
]);
const FIXED = {
  "content-security-policy": "sandbox; default-src 'none'; frame-ancestors 'none'",
  "x-content-type-options": "nosniff",
  "cross-origin-resource-policy": "same-origin",
  "referrer-policy": "no-referrer",
  "strict-transport-security": "max-age=63072000",
};

function refuse(status, text) {
  return new Response(text, { status, headers: { ...FIXED, "content-type": "text/plain; charset=utf-8" } });
}

async function pass(res) {
  const type = res.headers.get("content-type");
  if (type !== null && !JSON_TYPE.test(type)) return refuse(502, "bad gateway\n");
  if (type === null && res.body !== null && (await res.arrayBuffer()).byteLength > 0) return refuse(502, "bad gateway\n");
  const headers = new Headers(FIXED);
  for (const [name, value] of res.headers) if (KEEP.has(name)) headers.set(name, value);
  const empty = type === null || [204, 205, 304].includes(res.status);
  return new Response(empty ? null : res.body, { status: res.status, headers });
}

export default {
  async fetch(request) {
    if (!API.test(new URL(request.url).pathname)) return refuse(404, "not found\n");
    const headers = new Headers(request.headers);
    headers.delete("cookie");
    return await pass(await fetch(new Request(request, { headers, redirect: "manual" })));
  },
};
