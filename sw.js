// 중부GA 업무공유 – decrypts the encrypted files in the browser after login.
// Holds the key in memory only (never in storage); asks the open page again if restarted.
const VIRTUAL = /^(img|docs|pdf-preview|_blob)\//;
let key = null, manifest = null, waiting = null, token = '', apiUrl = '', packTag = '';
const REMOTE = /^_blob\/u[0-9a-f]{32}$/;
const plain = new Map(); let plainBytes = 0; const LIMIT = 80e6;
const inflight = new Map();

self.addEventListener('install', () => self.skipWaiting());
self.addEventListener('activate', e => e.waitUntil(self.clients.claim()));

async function unlock(raw) {
  const k = await crypto.subtle.importKey('raw', raw, 'AES-GCM', false, ['decrypt']);
  const r = await fetch('m.bin', {cache: 'no-cache'});
  if (!r.ok) throw Error('m.bin ' + r.status);
  const b = new Uint8Array(await r.arrayBuffer());
  const m = JSON.parse(new TextDecoder().decode(await crypto.subtle.decrypt({name: 'AES-GCM', iv: b.slice(0, 12)}, k, b.slice(12))));
  key = k; manifest = m;
  // 자료 묶음이 바뀌면(m.bin 변경) 저장해 둔 묶음 조각을 새로 받도록 구분값을 둡니다.
  packTag = [...new Uint8Array(await crypto.subtle.digest('SHA-256', b))].slice(0, 8).map(x => x.toString(16).padStart(2, '0')).join('');
}
function forget() { key = null; manifest = null; token = ''; apiUrl = ''; plain.clear(); plainBytes = 0; inflight.clear(); }

self.addEventListener('message', e => {
  const d = e.data || {}, port = e.ports && e.ports[0];
  if (d.type === 'key') {
    if (d.t) token = String(d.t); if (d.api && /^https:\/\/script\.google\.com\//.test(d.api)) apiUrl = d.api;
    const p = (key && manifest ? Promise.resolve() : unlock(d.k)).then(() => { port && port.postMessage({ok: true}); if (waiting) { waiting.resolve(); waiting = null; } })
      .catch(err => port && port.postMessage({ok: false, err: String(err)}));
    e.waitUntil(p);
  } else if (d.type === 'forget') { forget(); port && port.postMessage({ok: true}); }
  else if (d.type === 'claim') e.waitUntil(self.clients.claim());
});

async function needKey() {
  if (manifest) return true;
  if (!waiting) {
    let resolve; const promise = new Promise(r => { resolve = r; });
    waiting = {promise, resolve};
    for (const c of await self.clients.matchAll({type: 'window'})) c.postMessage({type: 'need-key'});
  }
  await Promise.race([waiting.promise, new Promise(r => setTimeout(r, 6000))]);
  return !!manifest;
}

async function remoteBytes(id) {          // uploaded by an admin: encrypted parts kept on the private Drive
  if (!token || !apiUrl) throw Error('no session');
  const get = async n => { const r = await fetch(apiUrl, {method: 'POST', body: JSON.stringify({a: 'blob', t: token, id, n})}); const j = await r.json(); if (!j.ok) throw Error(j.err || 'blob'); return j; };
  const first = await get(0);
  const rest = await Promise.all(Array.from({length: Math.max(0, (first.parts || 1) - 1)}, (_, i) => get(i + 1)));
  const all = [first, ...rest];
  const bins = all.map(j => Uint8Array.from(atob(j.data), c => c.charCodeAt(0)));
  const buf = new Uint8Array(bins.reduce((a, b) => a + b.length, 0)); let o = 0; for (const b of bins) { buf.set(b, o); o += b.length; }
  return {buf, type: first.type};
}
const remoteType = new Map();
// 속도 개선: 서버·GitHub에서 받은 '암호화된' 바이트를 브라우저 저장소(Cache Storage)에 보관합니다.
// 평문은 저장하지 않으며, 열 때마다 메모리에서만 복호화합니다.
const ENC_CACHE = 'ga-enc-v1';
const encKey = name => new Request(new URL('__enc__/' + encodeURIComponent(name), self.registration.scope).href);
async function encGet(name) {
  try { const hit = await (await caches.open(ENC_CACHE)).match(encKey(name)); if (hit) return {buf: new Uint8Array(await hit.arrayBuffer()), type: hit.headers.get('x-type') || ''}; } catch {}
  return null;
}
async function encPut(name, buf, type) {
  try { await (await caches.open(ENC_CACHE)).put(encKey(name), new Response(buf, {headers: {'x-type': type || ''}})); } catch {}
}
async function encDrop(name) { try { await (await caches.open(ENC_CACHE)).delete(encKey(name)); } catch {} }
async function decryptBytes(buf) { return crypto.subtle.decrypt({name: 'AES-GCM', iv: buf.slice(0, 12)}, key, buf.slice(12)); }
async function getPlain(path) {
  if (plain.has(path)) { const v = plain.get(path); plain.delete(path); plain.set(path, v); return v; }
  if (inflight.has(path)) return inflight.get(path);
  if (!manifest[path]) {
    const p = (async () => {
      const name = 'remote/' + path.slice(6);
      let out = null, hit = await encGet(name);
      if (hit) { try { out = await decryptBytes(hit.buf); remoteType.set(path, hit.type || 'application/octet-stream'); } catch { out = null; await encDrop(name); } }
      if (!out) {
        const {buf, type} = await remoteBytes(path.slice(6)); remoteType.set(path, type || 'application/octet-stream');
        out = await decryptBytes(buf);
        encPut(name, buf, type);
      }
      plain.set(path, out); plainBytes += out.byteLength;
      for (const [k, v] of plain) { if (plainBytes <= LIMIT) break; plain.delete(k); plainBytes -= v.byteLength; }
      return out;
    })();
    inflight.set(path, p);
    try { return await p; } finally { inflight.delete(path); }
  }
  const [pack, off, len] = manifest[path];
  const p = (async () => {
    const url = 'p/' + pack + '.bin';
    const name = 'pack/' + packTag + '/' + pack + '/' + off + '/' + len;
    let out = null, hit = await encGet(name);
    if (hit && hit.buf.byteLength === len) { try { out = await decryptBytes(hit.buf); } catch { out = null; await encDrop(name); } }
    if (!out) {
      let r = await fetch(url, {headers: {Range: 'bytes=' + off + '-' + (off + len - 1)}});
      let buf;
      const cr = r.headers.get('content-range') || '';
      if (r.status === 206 && cr.startsWith('bytes ' + off + '-')) buf = await r.arrayBuffer();
      else if (r.ok) buf = (await r.arrayBuffer()).slice(off, off + len);
      else throw Error(url + ' ' + r.status);
      if (buf.byteLength !== len) throw Error('length');
      const b = new Uint8Array(buf);
      out = await decryptBytes(b);
      encPut(name, b, '');
    }
    plain.set(path, out); plainBytes += out.byteLength;
    for (const [k, v] of plain) { if (plainBytes <= LIMIT) break; plain.delete(k); plainBytes -= v.byteLength; }
    return out;
  })();
  inflight.set(path, p);
  try { return await p; } finally { inflight.delete(path); }
}

self.addEventListener('fetch', e => {
  const u = new URL(e.request.url);
  if (u.origin !== self.location.origin || e.request.method !== 'GET') return;
  const scope = new URL(self.registration.scope).pathname;
  if (!u.pathname.startsWith(scope)) return;
  // PDF 문서 탭은 '주소.pdf'로 열어요: _blob/<id>.pdf 도 _blob/<id> 로 받아요.
  const path = decodeURIComponent(u.pathname.slice(scope.length)).replace(/^(_blob\/[^/.]+)\.pdf$/i, '$1');
  if (!VIRTUAL.test(path)) return;
  e.respondWith((async () => {
    if (!(await needKey())) return new Response('로그인이 필요해요.', {status: 401, headers: {'Content-Type': 'text/plain; charset=utf-8'}});
    const ent = manifest[path] || (REMOTE.test(path) ? [null, 0, 0, null] : null);
    if (!ent) return new Response('', {status: 404});
    let body;
    try { body = await getPlain(path); }
    catch { return new Response('', {status: 502}); }
    const type = ent[3] || remoteType.get(path) || 'application/octet-stream', size = body.byteLength;
    const range = e.request.headers.get('range');
    const m = range && /bytes=(\d*)-(\d*)/.exec(range);
    if (m && (m[1] || m[2])) {
      let a = m[1] ? +m[1] : size - +m[2], b = m[1] && m[2] ? Math.min(+m[2], size - 1) : size - 1;
      if (a >= size || a > b) return new Response('', {status: 416, headers: {'Content-Range': 'bytes */' + size}});
      return new Response(body.slice(a, b + 1), {status: 206, headers: {'Content-Type': type, 'Content-Length': String(b - a + 1), 'Content-Range': 'bytes ' + a + '-' + b + '/' + size, 'Accept-Ranges': 'bytes', 'Cache-Control': 'no-store'}});
    }
    return new Response(body, {status: 200, headers: {'Content-Type': type, 'Content-Length': String(size), 'Accept-Ranges': 'bytes', 'Cache-Control': 'no-store'}});
  })());
});
