'use strict';
/**
 * Mymensingh Strangers — anonymous text-only stranger chat (Mymensingh division).
 * No signup, no profiles, chats live in memory only and are deleted when either
 * person leaves. Only a reported chat is saved (reports/*.json) for admin review.
 *
 * Security hardening (see SECURITY.md):
 *  - strict input validation, message-type allowlist, size/rate limits everywhere
 *  - per-IP connection, concurrency, queue, report and admin-attempt limits
 *  - timing-safe admin token check; admin disabled unless a long token is set
 *  - WebSocket origin check, heartbeat + idle timeout, max payload
 *  - security headers incl. nonce-based CSP; only the landing page is served
 *  - proxy-aware client IP (x-forwarded-for trusted only behind a known proxy)
 */
const http = require('http');
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const { WebSocketServer } = require('ws');

const PORT = Number(process.env.PORT) || 3000;
const ADMIN_TOKEN = process.env.ADMIN_TOKEN || '';
const ADMIN_ENABLED = ADMIN_TOKEN.length >= 24; // refuse weak/absent token
const GEO_CHECK = (process.env.GEO_CHECK || 'off').toLowerCase(); // off | warn | block
// Trust x-forwarded-for only when we know a proxy sits in front (Render sets
// RENDER=true). TRUST_PROXY = number of trusted proxy hops (default: 1 on
// Render, 0 elsewhere). Trusting it unconditionally lets anyone spoof their
// IP to evade bans/rate limits or frame someone else.
const TRUST_PROXY = process.env.TRUST_PROXY !== undefined
  ? Math.max(0, Math.min(5, parseInt(process.env.TRUST_PROXY, 10) || 0))
  : (process.env.RENDER ? 1 : 0);
// Extra allowed WebSocket origins, comma-separated (same-host always allowed).
const ALLOWED_ORIGINS = new Set(
  (process.env.ALLOWED_ORIGINS || '').split(',').map(s => s.trim()).filter(Boolean));

const DISTRICTS = ['Mymensingh', 'Jamalpur', 'Sherpur', 'Netrokona'];
const FALLBACK_MS = 8000;          // same-district first, whole division after 8s
const MAX_MSG_LEN = 1000;
const MSG_RATE = 30;               // messages per minute per socket
const TYPING_RATE = 20;            // typing events per minute per socket
const ACTION_RATE = 30;            // join/next/end/report/block per minute per socket
const CONN_RATE = 20;              // new connections per minute per IP
const MAX_CONN_PER_IP = 4;         // concurrent sockets per IP (queue flooding)
const MAX_CLIENTS = 2000;          // global concurrent socket cap
const MAX_QUEUE = 1000;
const MAX_LOG = 500;               // transcript lines kept per room (memory cap)
const REPORT_RATE = 5;             // reports saved per hour per IP (disk-fill guard)
const MAX_REPORT_FILES = 500;      // oldest reports pruned beyond this
const ADMIN_FAIL_LIMIT = 10;       // failed admin logins per 10 min per IP
const BAN_MS = 30 * 60 * 1000;     // temporary block ban: 30 minutes
const IDLE_MS = 5 * 60 * 1000;     // drop sockets idle (no message) this long
const HEARTBEAT_MS = 30000;        // ping/pong liveness check
const REPORTS_DIR = path.join(__dirname, 'reports');
fs.mkdirSync(REPORTS_DIR, { recursive: true });

const INDEX_TEMPLATE = fs.readFileSync(path.join(__dirname, 'public', 'index.html'), 'utf8');

if (!ADMIN_ENABLED) {
  console.warn('[security] ADMIN_TOKEN missing or shorter than 24 chars — /admin is DISABLED.');
}

/* ---------- helpers ---------- */
function clientIp(req) {
  const remote = req.socket.remoteAddress || 'unknown';
  if (TRUST_PROXY > 0) {
    const fwd = req.headers['x-forwarded-for'];
    if (typeof fwd === 'string' && fwd) {
      const parts = fwd.split(',').map(s => s.trim()).filter(Boolean);
      // The real client is TRUST_PROXY entries from the right; anything
      // further left could have been spoofed by the client itself.
      const ip = parts[parts.length - TRUST_PROXY];
      if (ip && ip.length <= 45) return ip;
    }
  }
  return remote;
}
function sha256(s) { return crypto.createHash('sha256').update(String(s)).digest(); }
const ADMIN_TOKEN_HASH = ADMIN_ENABLED ? sha256(ADMIN_TOKEN) : null;
function tokenOk(candidate) {
  if (!ADMIN_ENABLED || typeof candidate !== 'string' || !candidate) return false;
  // Hash both sides first so timingSafeEqual always compares equal lengths
  // and response time leaks nothing about the real token.
  return crypto.timingSafeEqual(sha256(candidate), ADMIN_TOKEN_HASH);
}
// Sliding-window rate limiter over a Map<key, timestamps[]>.
function rateLimited(map, key, limit, windowMs) {
  const now = Date.now();
  let hits = map.get(key);
  if (!hits) { hits = []; map.set(key, hits); }
  while (hits.length && now - hits[0] >= windowMs) hits.shift();
  if (hits.length >= limit) return true;
  hits.push(now);
  return false;
}
function cleanText(s, max) {
  // Strip control chars (keep \n and \t) so messages can't smuggle terminal
  // escapes / bidi tricks into logs or the admin view.
  return s.replace(/[\u0000-\u0008\u000B\u000C\u000E-\u001F\u007F]/g, '').slice(0, max).trim();
}

/* ---------- State (memory only) ---------- */
const clients = new Set();       // all sockets
const queue = [];                // waiting sockets
const bans = new Map();          // ip -> ban expiry timestamp
const connHits = new Map();      // ip -> [timestamps]
const connPerIp = new Map();     // ip -> concurrent socket count
const reportHits = new Map();    // ip -> [timestamps]
const adminFails = new Map();    // ip -> [timestamps]

// Periodic cleanup so attacker-controlled keys can't grow maps without bound.
setInterval(() => {
  const now = Date.now();
  for (const [ip, exp] of bans) if (exp <= now) bans.delete(ip);
  for (const map of [connHits, reportHits, adminFails]) {
    for (const [k, hits] of map) {
      while (hits.length && now - hits[0] >= 3600000) hits.shift();
      if (!hits.length) map.delete(k);
    }
  }
}, 60000).unref();

/* ---------- HTTP ---------- */
function securityHeaders(nonce) {
  return {
    'Content-Security-Policy':
      `default-src 'none'; script-src 'nonce-${nonce}'; style-src 'nonce-${nonce}'; ` +
      `connect-src 'self'; img-src 'none'; font-src 'none'; media-src 'none'; ` +
      `base-uri 'none'; form-action 'none'; frame-ancestors 'none'`,
    'X-Content-Type-Options': 'nosniff',
    'X-Frame-Options': 'DENY',
    'Referrer-Policy': 'no-referrer',
    'Permissions-Policy': 'camera=(), microphone=(), geolocation=(), payment=(), usb=()',
    'Cross-Origin-Opener-Policy': 'same-origin',
    'Cross-Origin-Resource-Policy': 'same-origin',
    // HSTS: Render terminates TLS, so browsers only ever see HTTPS in prod.
    'Strict-Transport-Security': 'max-age=31536000; includeSubDomains',
    'Cache-Control': 'no-store',
  };
}
function reply(res, status, type, body, extra) {
  res.writeHead(status, { 'Content-Type': type, ...securityHeaders(crypto.randomBytes(16).toString('base64')), ...extra });
  res.end(body);
}

const server = http.createServer((req, res) => {
  try {
    if (req.method !== 'GET' && req.method !== 'HEAD') {
      return reply(res, 405, 'text/plain; charset=utf-8', 'Method not allowed', { Allow: 'GET, HEAD' });
    }
    let url;
    try { url = new URL(req.url, 'http://localhost'); }
    catch { return reply(res, 400, 'text/plain; charset=utf-8', 'Bad request'); }

    // Only exact, intended routes are served — no static file serving at all,
    // so there is no path-traversal / directory-listing surface.
    if (url.pathname === '/' || url.pathname === '/index.html') {
      const nonce = crypto.randomBytes(16).toString('base64');
      const html = INDEX_TEMPLATE.split('__CSP_NONCE__').join(nonce);
      res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8', ...securityHeaders(nonce) });
      return res.end(req.method === 'HEAD' ? undefined : html);
    }
    if (url.pathname === '/health') {
      return reply(res, 200, 'application/json', JSON.stringify({ ok: true, online: clients.size }));
    }
    if (url.pathname === '/admin') {
      const ip = clientIp(req);
      // Bearer header preferred; ?token= kept for convenience (note: query
      // strings can land in logs/history — see SECURITY.md).
      const auth = req.headers.authorization || '';
      const candidate = auth.startsWith('Bearer ') ? auth.slice(7) : url.searchParams.get('token');
      if (!tokenOk(candidate)) {
        const locked = rateLimited(adminFails, ip, ADMIN_FAIL_LIMIT, 10 * 60000);
        return reply(res, locked ? 429 : 401, 'text/plain; charset=utf-8',
          locked ? 'Too many failed attempts. Try again later.' : 'Unauthorized.');
      }
      let files = [];
      try {
        files = fs.readdirSync(REPORTS_DIR)
          .filter(f => /^[0-9]+-[0-9a-f-]{36}\.json$/.test(f)) // only our own report names
          .sort().reverse();
      } catch {}
      const reports = files.slice(0, 100).map(f => {
        try { return { file: f, ...JSON.parse(fs.readFileSync(path.join(REPORTS_DIR, f), 'utf8')) }; }
        catch { return { file: f, error: 'unreadable' }; }
      });
      return reply(res, 200, 'application/json', JSON.stringify({ count: files.length, reports }, null, 2));
    }
    return reply(res, 404, 'text/plain; charset=utf-8', 'Not found');
  } catch (err) {
    console.error('[http]', err && err.message);
    if (!res.headersSent) reply(res, 500, 'text/plain; charset=utf-8', 'Server error');
    else res.end();
  }
});
server.headersTimeout = 10000;   // slowloris guards
server.requestTimeout = 30000;
server.keepAliveTimeout = 5000;
server.maxConnections = 5000;
server.on('clientError', (err, socket) => { try { socket.destroy(); } catch {} });

/* ---------- Matching ---------- */
function send(ws, obj) { if (ws.readyState === ws.OPEN) ws.send(JSON.stringify(obj)); }
let onlineTimer = null;
function broadcastOnline() {
  if (onlineTimer) return; // throttle: at most ~2 broadcasts/sec
  onlineTimer = setTimeout(() => {
    onlineTimer = null;
    const msg = JSON.stringify({ type: 'online', count: clients.size });
    for (const ws of clients) if (ws.readyState === ws.OPEN) ws.send(msg);
  }, 500);
  onlineTimer.unref();
}
function removeFromQueue(ws) {
  const i = queue.indexOf(ws);
  if (i !== -1) queue.splice(i, 1);
  if (ws._fallbackTimer) { clearTimeout(ws._fallbackTimer); ws._fallbackTimer = null; }
}
function tryMatch(ws) {
  let partner = queue.find(q => q !== ws && q._district === ws._district && q.readyState === q.OPEN);
  if (!partner) {
    const now = Date.now();
    partner = queue.find(q => q !== ws && q.readyState === q.OPEN &&
      (ws._divisionReady || now - q._queuedAt >= FALLBACK_MS));
  }
  if (!partner) return false;
  removeFromQueue(ws); removeFromQueue(partner);
  const room = { id: crypto.randomUUID(), a: ws, b: partner, log: [], startedAt: new Date().toISOString() };
  ws._room = room; partner._room = room;
  send(ws, { type: 'matched', district: partner._district, sameDistrict: partner._district === ws._district });
  send(partner, { type: 'matched', district: ws._district, sameDistrict: partner._district === ws._district });
  return true;
}
function enqueue(ws) {
  ws._queuedAt = Date.now();
  ws._divisionReady = false;
  if (tryMatch(ws)) return;
  if (queue.length >= MAX_QUEUE) return send(ws, { type: 'error', message: 'Server busy. Ektu pore try koro.' });
  queue.push(ws);
  send(ws, { type: 'waiting' });
  ws._fallbackTimer = setTimeout(() => {
    ws._divisionReady = true;
    if (queue.includes(ws)) tryMatch(ws);
  }, FALLBACK_MS);
}
function endRoom(ws, reason) {
  const room = ws._room;
  if (!room) return;
  const other = room.a === ws ? room.b : room.a;
  ws._room = null; if (other) other._room = null;
  room.log.length = 0; // chat deleted from memory
  if (other && other.readyState === other.OPEN) send(other, { type: 'partner_left', reason: reason || 'left' });
}

/* ---------- Safety filters ---------- */
const PHONE_RE = /(?:\+?880|0)1[3-9]\d{8}/;                 // BD mobile number
const LONG_DIGITS_RE = /\d[\d\s-]{8,}\d/;                    // long digit runs (phone/card)
function personalInfoWarning(text) {
  if (PHONE_RE.test(text.replace(/[\s-]/g, ''))) return 'phone';
  if (LONG_DIGITS_RE.test(text)) return 'digits';
  return null;
}

/* ---------- WebSocket ---------- */
function originOk(req) {
  const origin = req.headers.origin;
  if (!origin) return true; // non-browser clients send none; browsers always do
  try {
    const o = new URL(origin);
    if (o.host === req.headers.host) return true;          // same site
    if (o.hostname === 'localhost' || o.hostname === '127.0.0.1') return true; // dev
    return ALLOWED_ORIGINS.has(origin);
  } catch { return false; }
}

const wss = new WebSocketServer({
  server,
  maxPayload: 16 * 1024,
  verifyClient: (info, cb) => {
    // Cross-site WebSocket hijacking guard + global cap, before upgrade.
    if (!originOk(info.req)) return cb(false, 403, 'Forbidden origin');
    if (clients.size >= MAX_CLIENTS) return cb(false, 503, 'Server busy');
    cb(true);
  },
});

wss.on('connection', (ws, req) => {
  const ip = clientIp(req);
  ws._ip = ip; ws._room = null; ws._district = null;
  ws._msgTimes = []; ws._typingTimes = []; ws._actionTimes = [];
  ws._alive = true; ws._lastSeen = Date.now();

  if ((bans.get(ip) || 0) > Date.now()) {
    send(ws, { type: 'banned', minutes: Math.ceil((bans.get(ip) - Date.now()) / 60000) });
    return ws.close(1008, 'banned');
  }
  if (rateLimited(connHits, ip, CONN_RATE, 60000)) {
    send(ws, { type: 'error', message: 'Too many connections. Ektu pore try koro.' });
    return ws.close(1008, 'rate limited');
  }
  if ((connPerIp.get(ip) || 0) >= MAX_CONN_PER_IP) {
    send(ws, { type: 'error', message: 'Too many open connections from your network.' });
    return ws.close(1008, 'too many connections');
  }
  connPerIp.set(ip, (connPerIp.get(ip) || 0) + 1);

  clients.add(ws);
  broadcastOnline();
  send(ws, { type: 'hello', districts: DISTRICTS });

  if (GEO_CHECK !== 'off') {
    fetch(`https://ipapi.co/${encodeURIComponent(ip)}/json/`,
      { signal: AbortSignal.timeout(4000), headers: { 'User-Agent': 'mymensingh-strangers' } })
      .then(r => r.json())
      .then(g => {
        const inBd = g && g.country_code === 'BD';
        const inDiv = inBd && /mymensingh/i.test(g.region || '');
        if (!inDiv && ws.readyState === ws.OPEN) {
          if (GEO_CHECK === 'block') { send(ws, { type: 'geo_blocked' }); ws.close(1008, 'region'); }
          else send(ws, { type: 'geo_warn', region: String((g && g.region) || 'unknown').slice(0, 60) });
        }
      })
      .catch(() => {}); // never hard-fail on geo lookup
  }

  ws.on('pong', () => { ws._alive = true; }); // _lastSeen tracks real messages only

  ws.on('message', raw => {
    ws._lastSeen = Date.now();
    let m;
    try { m = JSON.parse(raw.toString()); } catch { return; }
    // Must be a plain object with a known string type — anything else
    // (null, arrays, numbers, unknown types) is dropped, never crashes us.
    if (!m || typeof m !== 'object' || Array.isArray(m) || typeof m.type !== 'string') return;

    const isAction = ['join', 'next', 'end', 'report', 'block'].includes(m.type);
    if (isAction && rateLimited({ get: () => ws._actionTimes, set: () => {} }, null, ACTION_RATE, 60000)) {
      return send(ws, { type: 'error', message: 'Slow down — rate limit.' });
    }

    switch (m.type) {
      case 'join': {
        if (m.adult !== true) return send(ws, { type: 'error', message: '18+ confirmation lagbe.' });
        if (typeof m.district !== 'string' || !DISTRICTS.includes(m.district)) {
          return send(ws, { type: 'error', message: 'District select koro.' });
        }
        if (ws._room) endRoom(ws, 'next');
        removeFromQueue(ws);
        ws._district = m.district;
        return enqueue(ws);
      }
      case 'msg': {
        if (!ws._room || typeof m.text !== 'string') return;
        const text = cleanText(m.text, MAX_MSG_LEN);
        if (!text) return;
        if (rateLimited({ get: () => ws._msgTimes, set: () => {} }, null, MSG_RATE, 60000)) {
          return send(ws, { type: 'error', message: 'Slow down — rate limit.' });
        }
        const warn = personalInfoWarning(text);
        if (warn) send(ws, { type: 'safety_warn', kind: warn });
        if (ws._room.log.length < MAX_LOG) {
          ws._room.log.push({ from: ws === ws._room.a ? 'A' : 'B', text, at: new Date().toISOString() });
        }
        const other = ws._room.a === ws ? ws._room.b : ws._room.a;
        return send(other, { type: 'msg', text });
      }
      case 'typing': {
        if (!ws._room) return;
        if (rateLimited({ get: () => ws._typingTimes, set: () => {} }, null, TYPING_RATE, 60000)) return;
        const other = ws._room.a === ws ? ws._room.b : ws._room.a;
        return send(other, { type: 'typing' });
      }
      case 'next': {
        endRoom(ws, 'next');
        removeFromQueue(ws);
        if (ws._district) enqueue(ws);
        return;
      }
      case 'end': {
        endRoom(ws, 'ended'); removeFromQueue(ws);
        return send(ws, { type: 'ended' });
      }
      case 'report':
      case 'block': {
        const room = ws._room;
        if (room) {
          const other = room.a === ws ? room.b : room.a;
          // Save transcript ONLY on report/block, for admin safety review,
          // and only within a per-IP quota so reports can't fill the disk.
          if (!rateLimited(reportHits, ws._ip, REPORT_RATE, 3600000)) {
            const report = {
              id: crypto.randomUUID(), kind: m.type, at: new Date().toISOString(),
              districts: [room.a._district, room.b._district],
              reporterIp: ws._ip, reportedIp: other ? other._ip : null,
              reason: typeof m.reason === 'string' ? cleanText(m.reason, 500) : '',
              transcript: room.log.slice(),
            };
            try {
              // Server-generated filename only — no user input in the path.
              fs.writeFileSync(
                path.join(REPORTS_DIR, `${Date.now()}-${report.id}.json`),
                JSON.stringify(report, null, 2), { mode: 0o600 });
              pruneReports();
            } catch (err) { console.error('[report]', err && err.message); }
          }
          if (m.type === 'block' && other) bans.set(other._ip, Date.now() + BAN_MS);
        }
        endRoom(ws, m.type);
        removeFromQueue(ws);
        return send(ws, { type: 'reported', kind: m.type });
      }
      default:
        return; // unknown message type: ignore
    }
  });

  ws.on('close', () => {
    removeFromQueue(ws);
    endRoom(ws, 'disconnected');
    clients.delete(ws);
    const n = (connPerIp.get(ip) || 1) - 1;
    if (n <= 0) connPerIp.delete(ip); else connPerIp.set(ip, n);
    broadcastOnline();
  });
  ws.on('error', () => {});
});

function pruneReports() {
  try {
    const files = fs.readdirSync(REPORTS_DIR)
      .filter(f => /^[0-9]+-[0-9a-f-]{36}\.json$/.test(f)).sort();
    while (files.length > MAX_REPORT_FILES) {
      try { fs.unlinkSync(path.join(REPORTS_DIR, files.shift())); } catch { break; }
    }
  } catch {}
}

// Heartbeat: drop dead/half-open sockets and long-idle connections so they
// can't squat in the queue or exhaust connection slots.
setInterval(() => {
  const now = Date.now();
  for (const ws of clients) {
    if (!ws._alive || now - ws._lastSeen > IDLE_MS) { try { ws.terminate(); } catch {} continue; }
    ws._alive = false;
    try { ws.ping(); } catch {}
  }
}, HEARTBEAT_MS).unref();

process.on('uncaughtException', err => console.error('[uncaught]', err && err.message));
process.on('unhandledRejection', err => console.error('[unhandled]', err && err.message));

server.listen(PORT, () => console.log(`Mymensingh Strangers running on port ${PORT}`));
