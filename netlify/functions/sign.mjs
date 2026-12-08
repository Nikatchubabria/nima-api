/* TikTok sign relay for the NIMA Studio desktop app.
 * The app asks the sign service THROUGH this function, so users need no key of their own and the key never ships inside the app.
 * Pass-through only (method, path after /sign, query, small body); a per-IP limit stops one user from burning the shared quota.
 * Config: Netlify environment variable EULER_API_KEY (the sign-service API key). */
const SIGN_HOST = 'https://tiktok.eulerstream.com';
const KEY = process.env.EULER_API_KEY || '';

const hits = new Map();   // best-effort per warm instance
function limited(key, max, win) {
  const now = Date.now(), a = (hits.get(key) || []).filter(t => now - t < win); a.push(now); hits.set(key, a);
  if (hits.size > 3000) for (const [k, v] of hits) if (!v.length || now - v[v.length - 1] > win) hits.delete(k);
  return a.length > max;
}
const J = (code, o) => new Response(JSON.stringify(o), { status: code, headers: { 'content-type': 'application/json', 'cache-control': 'no-store' } });

export default async (req, context) => {
  try {
    const u = new URL(req.url), M = req.method;
    if (!KEY) return J(503, { ok: false, error: 'sign relay not configured' });
    if (M !== 'GET' && M !== 'POST') return J(405, { ok: false, error: 'method' });
    const ip = (context && context.ip) || String(req.headers.get('x-nf-client-connection-ip') || '');
    if (limited('sign:' + ip, 12, 60000)) return J(429, { ok: false, error: 'too many requests, slow down' });
    const path = u.pathname.replace(/^\/\.netlify\/functions\/sign/, '').replace(/^\/sign/, '');
    if (!/^\/[A-Za-z0-9_\-\/.]*$/.test(path) || path.includes('..')) return J(400, { ok: false, error: 'path' });
    if ((+req.headers.get('content-length') || 0) > 200000) return J(413, { ok: false, error: 'too large' });
    const init = { method: M, headers: { 'x-api-key': KEY, accept: req.headers.get('accept') || '*/*' } };
    if (M === 'POST') { init.body = Buffer.from(await req.arrayBuffer()); const ct = req.headers.get('content-type'); if (ct) init.headers['content-type'] = ct; }
    const r = await fetch(SIGN_HOST + path + u.search, init);
    // the sign service hands back the TikTok session cookies in set-cookie headers (the connector needs them): pass every header through except the hop-by-hop / re-encoded ones
    const out = new Headers(); out.set('cache-control', 'no-store');
    for (const [k, v] of r.headers) { if (/^(content-encoding|content-length|transfer-encoding|connection|keep-alive|set-cookie|cache-control)$/i.test(k)) continue; out.set(k, v); }
    const sc = typeof r.headers.getSetCookie === 'function' ? r.headers.getSetCookie() : []; for (const c of sc) out.append('set-cookie', c);
    return new Response(Buffer.from(await r.arrayBuffer()), { status: r.status, headers: out });
  } catch (e) {
    console.error('sign relay error', e && e.message || e);
    return J(502, { ok: false, error: 'relay error' });
  }
};

export const config = { path: ['/sign/*'] };
