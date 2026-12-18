'use strict';
/**
 * Mymensingh Strangers — anonymous text-only stranger chat (Mymensingh division).
 * No signup, no profiles, chats live in memory only and are deleted when either
 * person leaves. Only a reported chat is saved (reports/*.json) for admin review.
 */
const http = require('http');
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const { WebSocketServer } = require('ws');

const PORT = process.env.PORT || 3000;
const ADMIN_TOKEN = process.env.ADMIN_TOKEN || '';
const GEO_CHECK = (process.env.GEO_CHECK || 'off').toLowerCase(); // off | warn | block
const DISTRICTS = ['Mymensingh', 'Jamalpur', 'Sherpur', 'Netrokona'];
const FALLBACK_MS = 8000;          // same-district first, whole division after 8s
const MAX_MSG_LEN = 1000;
const MSG_RATE = 30;               // messages per minute per socket
const CONN_RATE = 20;              // new connections per minute per IP
const BAN_MS = 30 * 60 * 1000;     // temporary block ban: 30 minutes
const REPORTS_DIR = path.join(__dirname, 'reports');
fs.mkdirSync(REPORTS_DIR, { recursive: true });

const INDEX = fs.readFileSync(path.join(__dirname, 'public', 'index.html'));

/* ---------- HTTP ---------- */
const server = http.createServer((req, res) => {
  const url = new URL(req.url, 'http://localhost');
  if (url.pathname === '/' || url.pathname === '/index.html') {
    res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8', 'Cache-Control': 'no-store' });
    return res.end(INDEX);
  }
  if (url.pathname === '/health') {
    res.writeHead(200, { 'Content-Type': 'application/json' });
    return res.end(JSON.stringify({ ok: true, online: clients.size }));
  }
  if (url.pathname === '/admin') {
    if (!ADMIN_TOKEN || url.searchParams.get('token') !== ADMIN_TOKEN) {
      res.writeHead(401, { 'Content-Type': 'text/plain' });
      return res.end('Unauthorized. Set ADMIN_TOKEN env var and use /admin?token=YOUR_TOKEN');
    }
    let files = [];
    try { files = fs.readdirSync(REPORTS_DIR).filter(f => f.endsWith('.json')).sort().reverse(); } catch {}
    const reports = files.slice(0, 100).map(f => {
      try { return { file: f, ...JSON.parse(fs.readFileSync(path.join(REPORTS_DIR, f), 'utf8')) }; }
      catch { return { file: f, error: 'unreadable' }; }
    });
    res.writeHead(200, { 'Content-Type': 'application/json' });
    return res.end(JSON.stringify({ count: files.length, reports }, null, 2));
  }
  res.writeHead(404, { 'Content-Type': 'text/plain' });
  res.end('Not found');
});

/* ---------- State (memory only) ---------- */
const clients = new Set();       // all sockets
const queue = [];                // waiting sockets
const bans = new Map();          // ip -> ban expiry timestamp
const connHits = new Map();      // ip -> [timestamps]

function clientIp(req) {
  const fwd = req.headers['x-forwarded-for'];
  if (fwd) return String(fwd).split(',')[0].trim();
  return req.socket.remoteAddress || 'unknown';
}
function send(ws, obj) { if (ws.readyState === ws.OPEN) ws.send(JSON.stringify(obj)); }
function broadcastOnline() {
  const msg = JSON.stringify({ type: 'online', count: clients.size });
  for (const ws of clients) if (ws.readyState === ws.OPEN) ws.send(msg);
}
function removeFromQueue(ws) {
  const i = queue.indexOf(ws);
  if (i !== -1) queue.splice(i, 1);
  if (ws._fallbackTimer) { clearTimeout(ws._fallbackTimer); ws._fallbackTimer = null; }
}

/* ---------- Matching ---------- */
function tryMatch(ws) {
  // 1) same district
  let partner = queue.find(q => q !== ws && q._district === ws._district && q.readyState === q.OPEN);
  // 2) whole division, but only if ws has waited long enough OR partner has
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
const wss = new WebSocketServer({ server, maxPayload: 16 * 1024 });

wss.on('connection', (ws, req) => {
  const ip = clientIp(req);
  ws._ip = ip; ws._room = null; ws._district = null; ws._msgTimes = [];

  if (bans.get(ip) && bans.get(ip) > Date.now()) {
    send(ws, { type: 'banned', minutes: Math.ceil((bans.get(ip) - Date.now()) / 60000) });
    return ws.close();
  }
  // connection rate limit per IP
  const now = Date.now();
  const hits = (connHits.get(ip) || []).filter(t => now - t < 60000);
  hits.push(now); connHits.set(ip, hits);
  if (hits.length > CONN_RATE) { send(ws, { type: 'error', message: 'Too many connections. Ektu pore try koro.' }); return ws.close(); }

  clients.add(ws);
  broadcastOnline();
  send(ws, { type: 'hello', districts: DISTRICTS });

  // Optional IP geolocation hook (off by default). GEO_CHECK=warn|block
  if (GEO_CHECK !== 'off') {
    fetch(`http://ip-api.com/json/${encodeURIComponent(ip)}?fields=status,countryCode,regionName`)
      .then(r => r.json())
      .then(g => {
        const inBd = g && g.status === 'success' && g.countryCode === 'BD';
        const inDiv = inBd && /mymensingh/i.test(g.regionName || '');
        if (!inDiv) {
          if (GEO_CHECK === 'block') { send(ws, { type: 'geo_blocked' }); ws.close(); }
          else send(ws, { type: 'geo_warn', region: (g && g.regionName) || 'unknown' });
        }
      })
      .catch(() => {}); // never hard-fail on geo lookup
  }

  ws.on('message', raw => {
    let m; try { m = JSON.parse(raw.toString()); } catch { return; }

    if (m.type === 'join') {
      if (m.adult !== true) return send(ws, { type: 'error', message: '18+ confirmation lagbe.' });
      if (!DISTRICTS.includes(m.district)) return send(ws, { type: 'error', message: 'District select koro.' });
      if (ws._room) endRoom(ws, 'next');
      removeFromQueue(ws);
      ws._district = m.district;
      return enqueue(ws);
    }

    if (m.type === 'msg') {
      if (!ws._room) return;
      const text = String(m.text || '').slice(0, MAX_MSG_LEN).trim();
      if (!text) return;
      const t = Date.now();
      ws._msgTimes = ws._msgTimes.filter(x => t - x < 60000);
      if (ws._msgTimes.length >= MSG_RATE) return send(ws, { type: 'error', message: 'Slow down — rate limit.' });
      ws._msgTimes.push(t);
      const warn = personalInfoWarning(text);
      if (warn) send(ws, { type: 'safety_warn', kind: warn });
      ws._room.log.push({ from: ws === ws._room.a ? 'A' : 'B', text, at: new Date().toISOString() });
      const other = ws._room.a === ws ? ws._room.b : ws._room.a;
      return send(other, { type: 'msg', text });
    }

    if (m.type === 'typing') {
      if (!ws._room) return;
      const other = ws._room.a === ws ? ws._room.b : ws._room.a;
      return send(other, { type: 'typing' });
    }

    if (m.type === 'next') {           // end this chat, find a new stranger
      endRoom(ws, 'next');
      removeFromQueue(ws);
      if (ws._district) enqueue(ws);
      return;
    }

    if (m.type === 'end') { endRoom(ws, 'ended'); removeFromQueue(ws); return send(ws, { type: 'ended' }); }

    if (m.type === 'report' || m.type === 'block') {
      const room = ws._room;
      if (room) {
        const other = room.a === ws ? room.b : room.a;
        // Save transcript ONLY on report/block, for admin safety review.
        const report = {
          id: crypto.randomUUID(), kind: m.type, at: new Date().toISOString(),
          districts: [room.a._district, room.b._district],
          reporterIp: ws._ip, reportedIp: other ? other._ip : null,
          reason: String(m.reason || '').slice(0, 500),
          transcript: room.log,
        };
        try { fs.writeFileSync(path.join(REPORTS_DIR, `${Date.now()}-${report.id}.json`), JSON.stringify(report, null, 2)); } catch {}
        if (m.type === 'block' && other) bans.set(other._ip, Date.now() + BAN_MS);
      }
      endRoom(ws, m.type);
      removeFromQueue(ws);
      return send(ws, { type: 'reported', kind: m.type });
    }
  });

  ws.on('close', () => {
    removeFromQueue(ws);
    endRoom(ws, 'disconnected');
    clients.delete(ws);
    broadcastOnline();
  });
  ws.on('error', () => {});
});

server.listen(PORT, () => console.log(`Mymensingh Strangers running on port ${PORT}`));
