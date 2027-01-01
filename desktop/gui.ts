/**
 * K-SHARE Lightweight Loopback Desktop GUI (Windows / macOS / Linux)
 * - Strictly bound to 127.0.0.1 with per-launch session Bearer auth & Host validation
 * - Native OS file/folder pickers via execFile (no shell interpolation)
 * - Live WebSocket state stream covering discovery, send/receive, pairing SAS,
 *   incoming approvals, progress, history, clipboard, gesture camera mode, and settings
 */

import { execFile, spawn } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import { WebSocket, WebSocketServer } from 'ws';
import {
  getSystemClipboardText,
  type DesktopSettingsSnapshot,
  type KShareDesktopAgent,
} from './kshare-agent.ts';

function execPicker(cmd: string, args: string[]): Promise<string[]> {
  return new Promise((resolve) => {
    execFile(cmd, args, { timeout: 120_000, maxBuffer: 2 * 1024 * 1024 }, (err, stdout) => {
      if (err || !stdout.trim()) return resolve([]);
      resolve(
        stdout
          .split(/\r?\n/)
          .map((s) => s.trim())
          .filter(Boolean)
      );
    });
  });
}

async function pickNativePaths(mode: 'files' | 'folder'): Promise<string[]> {
  if (process.platform === 'linux') {
    if (mode === 'folder') {
      const res = await execPicker('zenity', ['--file-selection', '--directory', '--title=Select Folder for K-SHARE']);
      if (res.length > 0) return res;
      return execPicker('kdialog', ['--getexistingdirectory', os.homedir()]);
    }
    const res = await execPicker('zenity', ['--file-selection', '--multiple', '--separator=\n', '--title=Select Files for K-SHARE']);
    if (res.length > 0) return res;
    return execPicker('kdialog', ['--getopenfilename', os.homedir(), '--multiple', '--separate-output']);
  }

  if (process.platform === 'darwin') {
    const script =
      mode === 'folder'
        ? 'POSIX path of (choose folder with prompt "Select Folder for K-SHARE")'
        : 'set fs to (choose file with prompt "Select Files for K-SHARE" with multiple selections allowed)\nset out to ""\nrepeat with f in fs\nset out to out & POSIX path of f & linefeed\nend repeat\nreturn out';
    return execPicker('osascript', ['-e', script]);
  }

  if (process.platform === 'win32') {
    const script =
      mode === 'folder'
        ? 'Add-Type -AssemblyName System.Windows.Forms; $d=New-Object System.Windows.Forms.FolderBrowserDialog; if($d.ShowDialog() -eq "OK"){$d.SelectedPath}'
        : 'Add-Type -AssemblyName System.Windows.Forms; $d=New-Object System.Windows.Forms.OpenFileDialog; $d.Multiselect=$true; if($d.ShowDialog() -eq "OK"){$d.FileNames}';
    return execPicker('powershell.exe', ['-NoProfile', '-STA', '-Command', script]);
  }
  return [];
}

function launchAppWindow(url: string): void {
  const candidates =
    process.platform === 'win32'
      ? ['msedge', 'chrome']
      : process.platform === 'darwin'
        ? ['/Applications/Google Chrome.app/Contents/MacOS/Google Chrome', 'open']
        : ['chromium', 'chromium-browser', 'google-chrome', 'xdg-open'];

  for (const bin of candidates) {
    try {
      const isAppMode = /chrome|chromium|msedge/i.test(bin);
      const args = isAppMode ? [`--app=${url}`, '--window-size=1120,760'] : [url];
      const child = spawn(bin, args, { detached: true, stdio: 'ignore' });
      child.unref();
      return;
    } catch {
      // Try next binary
    }
  }
}

function renderDesktopGuiHtml(token: string): string {
  return `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width,initial-scale=1" />
<title>K-SHARE Desktop</title>
<style>
  :root { color-scheme: dark; --bg:#0B0D11; --panel:#12151C; --line:#232834; --text:#F3F4F6; --muted:#9CA3AF; --accent:#2563EB; --ok:#10B981; --warn:#F59E0B; --danger:#EF4444; }
  * { box-sizing:border-box; }
  body { margin:0; font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,sans-serif; background:var(--bg); color:var(--text); display:flex; min-height:100vh; }
  aside { width:220px; background:#0F1218; border-right:1px solid var(--line); padding:16px 12px; display:flex; flex-direction:column; gap:6px; }
  .brand { font-weight:700; font-size:16px; letter-spacing:-0.01em; padding:6px 10px 14px; border-bottom:1px solid var(--line); margin-bottom:6px; color:#fff; display:flex; align-items:center; gap:8px; }
  nav button { width:100%; text-align:left; background:transparent; border:0; color:var(--muted); padding:9px 12px; border-radius:8px; font-size:13px; cursor:pointer; }
  nav button.active, nav button:hover { background:#1A2030; color:#fff; }
  main { flex:1; padding:24px; overflow:auto; max-width:1080px; }
  .card { background:var(--panel); border:1px solid var(--line); border-radius:12px; padding:18px; margin-bottom:16px; }
  h2 { margin:0 0 12px; font-size:16px; font-weight:600; }
  .row { display:flex; align-items:center; justify-content:space-between; gap:12px; padding:10px 0; border-bottom:1px solid var(--line); }
  .row:last-child { border-bottom:0; }
  .btn { background:var(--accent); color:#fff; border:0; border-radius:8px; padding:8px 14px; font-size:12px; font-weight:500; cursor:pointer; }
  .btn.secondary { background:#1D2230; border:1px solid var(--line); color:var(--text); }
  .btn.danger { background:transparent; border:1px solid rgba(239,68,68,.4); color:var(--danger); }
  input, textarea, select { width:100%; background:#0D1016; border:1px solid var(--line); border-radius:8px; color:var(--text); padding:9px 12px; font-size:13px; }
  .mono { font-family:ui-monospace,SFMono-Regular,Menlo,monospace; font-size:12px; color:var(--muted); }
  .bar { height:6px; background:#1E2433; border-radius:4px; overflow:hidden; margin-top:6px; }
  .bar > span { display:block; height:100%; background:var(--accent); }
  .grid { display:grid; grid-template-columns:repeat(auto-fit,minmax(220px,1fr)); gap:12px; }
  .hidden { display:none !important; }
  .dropzone { border:1px dashed #374151; border-radius:10px; padding:18px; text-align:center; color:var(--muted); margin-bottom:12px; }
</style>
</head>
<body>
<aside>
  <div class="brand">
    <svg width="24" height="24" viewBox="0 0 36 36" fill="none"><rect width="36" height="36" rx="9" fill="#0C1B3D"/><path d="M12 11V25M12 18L19.5 11M15.2 15.2L20 25" stroke="#67E8F9" stroke-width="2.6" stroke-linecap="round" stroke-linejoin="round"/><path d="M17.5 18H25M22 14.8L25.2 18L22 21.2" stroke="#38BDF8" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round"/></svg>
    <span>K-SHARE</span>
  </div>
  <nav id="nav">
    <button data-tab="discovery" class="active">Nearby Devices</button>
    <button data-tab="send">Send Files</button>
    <button data-tab="transfers">Transfers</button>
    <button data-tab="clipboard">Clipboard</button>
    <button data-tab="history">History</button>
    <button data-tab="settings">Settings</button>
  </nav>
  <div style="margin-top:auto;padding:10px;border-top:1px solid var(--line)" class="mono" id="nodeMeta">Loading...</div>
</aside>
<main>
  <div id="alerts"></div>

  <section id="tab-discovery" class="card">
    <h2>Nearby &amp; Paired Devices</h2>
    <div id="peersList" class="mono">Scanning LAN via UDP 41234 + WebSocket...</div>
    <h2 style="margin-top:20px">Trusted Devices</h2>
    <div id="trustedList" class="mono">No paired devices yet.</div>
  </section>

  <section id="tab-send" class="card hidden">
    <h2>Send Files or Folders</h2>
    <div class="dropzone" id="dropzone">Drop files here or use native OS pickers below.</div>
    <div style="display:flex;gap:8px;flex-wrap:wrap;margin-bottom:12px">
      <button class="btn" id="btnPickFiles">Select Files</button>
      <button class="btn secondary" id="btnPickFolder">Select Folder</button>
      <button class="btn secondary" id="btnToggleCam">Gesture Camera Preview</button>
    </div>
    <div id="gestureArea" class="hidden" style="margin-bottom:12px">
      <video id="camVideo" autoplay playsinline muted style="width:100%;max-height:240px;border-radius:10px;background:#000"></video>
      <div class="mono" style="margin-top:4px">Local camera active (zero frames uploaded). Tap target below to send.</div>
    </div>
    <div id="queuedPaths" class="mono" style="margin-bottom:12px">No paths selected.</div>
    <div id="sendTargets"></div>
    <div style="margin-top:12px">
      <button class="btn" id="btnSendNow">Send to Selected Targets</button>
    </div>
  </section>

  <section id="tab-transfers" class="card hidden">
    <h2>Active Transfers</h2>
    <div id="transfersList" class="mono">No active transfers.</div>
  </section>

  <section id="tab-clipboard" class="card hidden">
    <h2>Encrypted Universal Clipboard</h2>
    <textarea id="clipText" rows="3" placeholder="Paste text or link to share with trusted devices..."></textarea>
    <div style="display:flex;gap:8px;margin:10px 0">
      <button class="btn secondary" id="btnReadSysClip">Read System Clipboard</button>
      <button class="btn" id="btnSendClip">Sync to Trusted Devices</button>
      <button class="btn danger" id="btnClearClip">Clear History</button>
    </div>
    <div id="clipHistory" class="mono"></div>
  </section>

  <section id="tab-history" class="card hidden">
    <h2>Transfer History</h2>
    <div id="historyList" class="mono">No completed transfers yet.</div>
  </section>

  <section id="tab-settings" class="card hidden">
    <h2>Desktop Node Settings</h2>
    <div class="grid">
      <div><label class="mono">Device Name</label><input id="setName" /></div>
      <div><label class="mono">Room ID</label><input id="setRoom" /></div>
      <div><label class="mono">Receive Directory</label><input id="setDir" /></div>
      <div><label class="mono">Acceptance Mode</label>
        <select id="setAccept">
          <option value="always-ask">Always Ask Before Receiving</option>
          <option value="auto-trusted">Auto-Accept Trusted Only</option>
        </select>
      </div>
    </div>
    <div style="display:flex;gap:8px;margin-top:14px">
      <button class="btn" id="btnSaveSettings">Save Settings</button>
      <button class="btn secondary" id="btnRotateKeys">Rotate Device Keys</button>
    </div>
  </section>
</main>
<script>
const TOKEN = ${JSON.stringify(token)};
let state = null;
const queuedPaths = [];
const selectedTargets = new Set();

function esc(s) {
  return String(s ?? '').replace(/[&<>"']/g, (c) => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
}

async function api(path, method='GET', body) {
  const res = await fetch(path, {
    method,
    headers: { 'Authorization': 'Bearer ' + TOKEN, 'Content-Type': 'application/json' },
    body: body ? JSON.stringify(body) : undefined,
  });
  return res.json();
}

function render() {
  if (!state) return;
  document.getElementById('nodeMeta').textContent = state.descriptor.deviceName + '\\n' + state.descriptor.deviceId + '\\nFP ' + state.descriptor.fingerprint.slice(0,12);

  const alertsEl = document.getElementById('alerts');
  let alertHtml = '';
  for (const p of state.pendingPairings || []) {
    alertHtml += '<div class="card" style="border-color:var(--accent)"><strong>SAS Pairing Request</strong> from ' + esc(p.peer.deviceName) + ' — Code: <span class="mono" style="color:#67E8F9;font-size:18px">' + esc(p.sasCode) + '</span> <div style="margin-top:10px;display:flex;gap:8px"><button class="btn" onclick="confirmPair(\\'' + esc(p.peer.deviceId) + '\\', true)">Match &amp; Trust</button><button class="btn danger" onclick="confirmPair(\\'' + esc(p.peer.deviceId) + '\\', false)">Reject</button></div></div>';
  }
  for (const o of state.pendingOffers || []) {
    alertHtml += '<div class="card" style="border-color:var(--warn)"><strong>Incoming Transfer</strong> from ' + esc(o.senderName) + ' (' + o.offer.files.length + ' files, ' + o.offer.totalBytes + ' B, ' + (o.isTrusted ? 'Trusted' : 'Unpaired') + ')<div style="margin-top:10px;display:flex;gap:8px"><button class="btn" onclick="decideOffer(\\'' + esc(o.offer.transferId) + '\\', true)">Accept</button><button class="btn danger" onclick="decideOffer(\\'' + esc(o.offer.transferId) + '\\', false)">Decline</button></div></div>';
  }
  alertsEl.innerHTML = alertHtml;

  const peersEl = document.getElementById('peersList');
  peersEl.innerHTML = (state.peers || []).length === 0 ? 'No nearby peers discovered yet.' : state.peers.map((p) =>
    '<div class="row"><div><strong>' + esc(p.deviceName) + '</strong><div class="mono">' + esc(p.platform.toUpperCase()) + ' · ' + esc(p.fingerprint.slice(0,12)) + (p.tcpEndpoint ? ' · TCP ' + esc(p.tcpEndpoint.host) + ':' + p.tcpEndpoint.port : '') + '</div></div><button class="btn secondary" onclick="pair(\\'' + esc(p.deviceId) + '\\')">Pair SAS</button></div>'
  ).join('');

  const trustedEl = document.getElementById('trustedList');
  trustedEl.innerHTML = (state.trustedDevices || []).length === 0 ? 'No trusted devices.' : state.trustedDevices.map((t) =>
    '<div class="row"><div><strong>' + esc(t.deviceName) + '</strong><div class="mono">' + esc(t.fingerprint.slice(0,16)) + '</div></div><button class="btn danger" onclick="revoke(\\'' + esc(t.deviceId) + '\\')">Revoke</button></div>'
  ).join('');

  document.getElementById('sendTargets').innerHTML = (state.peers || []).map((p) =>
    '<label style="display:flex;align-items:center;gap:8px;padding:6px 0"><input type="checkbox" style="width:auto" ' + (selectedTargets.has(p.deviceId)?'checked':'') + ' onchange="toggleTarget(\\'' + esc(p.deviceId) + '\\', this.checked)" /><span>' + esc(p.deviceName) + ' (' + esc(p.platform) + ')</span></label>'
  ).join('');

  document.getElementById('transfersList').innerHTML = (state.transfers || []).length === 0 ? 'No active transfers.' : state.transfers.map((t) => {
    const pct = t.totalBytes > 0 ? Math.min(100, Math.round((t.transferredBytes / t.totalBytes) * 100)) : 0;
    return '<div class="row" style="display:block"><div style="display:flex;justify-content:space-between"><strong>' + esc(t.direction.toUpperCase()) + ' · ' + esc(t.peerDeviceName) + '</strong><span class="mono">' + esc(t.state) + ' · ' + pct + '%</span></div><div class="bar"><span style="width:' + pct + '%"></span></div><div class="mono" style="margin-top:4px">' + t.transferredBytes + ' / ' + t.totalBytes + ' B · ' + esc(t.transport) + '</div></div>';
  }).join('');

  document.getElementById('clipHistory').innerHTML = (state.clipboardHistory || []).map((c) =>
    '<div class="row"><div>' + esc(c.text || '[PNG Image]') + '<div class="mono">' + esc(c.direction) + ' · ' + esc(c.contentType) + '</div></div></div>'
  ).join('') || 'Clipboard history empty.';

  document.getElementById('historyList').innerHTML = (state.history || []).map((h) =>
    '<div class="row"><div><strong>' + esc(h.direction.toUpperCase()) + ' · ' + esc(h.peerDeviceName) + '</strong><div class="mono">' + h.files.length + ' files · ' + h.totalBytes + ' B</div></div><span class="mono">' + (h.verifiedSha256 ? 'Verified SHA-256' : esc(h.state)) + '</span></div>'
  ).join('') || 'No transfer history.';

  if (document.activeElement.tagName !== 'INPUT' && document.activeElement.tagName !== 'SELECT') {
    document.getElementById('setName').value = state.settings.deviceName;
    document.getElementById('setRoom').value = state.settings.roomId;
    document.getElementById('setDir').value = state.settings.receiveDir;
    document.getElementById('setAccept').value = state.settings.acceptanceMode;
  }
}

window.toggleTarget = (id, on) => on ? selectedTargets.add(id) : selectedTargets.delete(id);
window.pair = (id) => api('/api/pair', 'POST', { deviceId: id });
window.confirmPair = (id, matched) => api('/api/pair/confirm', 'POST', { deviceId: id, matched });
window.decideOffer = (id, accept) => api('/api/offer/decide', 'POST', { transferId: id, accept, conflictPolicy: 'rename' });
window.revoke = (id) => api('/api/trust/revoke', 'POST', { deviceId: id });

document.querySelectorAll('#nav button').forEach((btn) => {
  btn.onclick = () => {
    document.querySelectorAll('#nav button').forEach((b) => b.classList.remove('active'));
    btn.classList.add('active');
    document.querySelectorAll('main > section').forEach((s) => s.classList.add('hidden'));
    document.getElementById('tab-' + btn.dataset.tab).classList.remove('hidden');
  };
});

function refreshQueued() {
  document.getElementById('queuedPaths').textContent = queuedPaths.length ? queuedPaths.join('\\n') : 'No paths selected.';
}
document.getElementById('btnPickFiles').onclick = async () => {
  const res = await api('/api/pick', 'POST', { mode: 'files' });
  for (const p of res.paths || []) queuedPaths.push(p);
  refreshQueued();
};
document.getElementById('btnPickFolder').onclick = async () => {
  const res = await api('/api/pick', 'POST', { mode: 'folder' });
  for (const p of res.paths || []) queuedPaths.push(p);
  refreshQueued();
};
document.getElementById('btnSendNow').onclick = async () => {
  if (!queuedPaths.length || !selectedTargets.size) return;
  await api('/api/send', 'POST', { paths: queuedPaths, targetDeviceIds: Array.from(selectedTargets) });
  queuedPaths.length = 0;
  refreshQueued();
};
document.getElementById('btnReadSysClip').onclick = async () => {
  const res = await api('/api/clipboard/system');
  if (res.text) document.getElementById('clipText').value = res.text;
};
document.getElementById('btnSendClip').onclick = async () => {
  const text = document.getElementById('clipText').value;
  if (!text.trim()) return;
  await api('/api/clipboard/send', 'POST', { text, sensitiveAuthorized: true });
  document.getElementById('clipText').value = '';
};
document.getElementById('btnClearClip').onclick = () => api('/api/clipboard/clear', 'POST');
document.getElementById('btnSaveSettings').onclick = () => api('/api/settings', 'POST', {
  deviceName: document.getElementById('setName').value,
  roomId: document.getElementById('setRoom').value,
  receiveDir: document.getElementById('setDir').value,
  acceptanceMode: document.getElementById('setAccept').value,
});
document.getElementById('btnRotateKeys').onclick = () => api('/api/identity/rotate', 'POST');

let camStream = null;
document.getElementById('btnToggleCam').onclick = async () => {
  const area = document.getElementById('gestureArea');
  if (camStream) {
    camStream.getTracks().forEach((t) => t.stop());
    camStream = null;
    area.classList.add('hidden');
    return;
  }
  try {
    camStream = await navigator.mediaDevices.getUserMedia({ video: true });
    document.getElementById('camVideo').srcObject = camStream;
    area.classList.remove('hidden');
  } catch (e) {
    alert('Camera unavailable: ' + e.message);
  }
};

api('/api/state').then((s) => { state = s; render(); });
const ws = new WebSocket('ws://' + location.host + '/ws?token=' + encodeURIComponent(TOKEN));
ws.onmessage = (ev) => { state = JSON.parse(ev.data); render(); };
</script>
</body>
</html>`;
}

export async function startDesktopGuiServer(
  agent: KShareDesktopAgent,
  options?: { port?: number; openWindow?: boolean }
): Promise<{ port: number; url: string; token: string; close: () => Promise<void> }> {
  const token = crypto.randomBytes(24).toString('base64url');

  const getState = () => ({
    descriptor: agent.getDescriptor(),
    peers: agent.getPeers(),
    trustedDevices: agent.getTrustedDevices(),
    transfers: agent.getTransfers(),
    history: agent.getHistory(),
    clipboardHistory: agent.getClipboardHistory(),
    pendingOffers: agent.getPendingOffers(),
    pendingPairings: agent.getPendingPairings(),
    settings: agent.getSettings(),
  });

  const isAllowedHost = (hostHeader?: string): boolean => {
    if (!hostHeader) return false;
    return /^(127\.0\.0\.1|localhost)(:\d+)?$/i.test(hostHeader);
  };

  const isAuthorized = (req: http.IncomingMessage): boolean => {
    const auth = req.headers.authorization || '';
    return auth === `Bearer ${token}`;
  };

  const readJson = (req: http.IncomingMessage): Promise<Record<string, unknown>> =>
    new Promise((resolve, reject) => {
      let body = '';
      req.on('data', (chunk) => {
        body += chunk;
        if (body.length > 1024 * 1024) {
          reject(new Error('Body too large'));
          req.destroy();
        }
      });
      req.on('end', () => {
        try {
          resolve(body ? (JSON.parse(body) as Record<string, unknown>) : {});
        } catch {
          reject(new Error('Invalid JSON'));
        }
      });
    });

  const server = http.createServer(async (req, res) => {
    if (!isAllowedHost(req.headers.host)) {
      res.writeHead(403, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ error: 'Host header rejected' }));
      return;
    }

    const url = new URL(req.url || '/', 'http://127.0.0.1');

    if (req.method === 'GET' && url.pathname === '/') {
      res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
      res.end(renderDesktopGuiHtml(token));
      return;
    }

    if (!isAuthorized(req)) {
      res.writeHead(401, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ error: 'Unauthorized' }));
      return;
    }

    const json = (code: number, payload: unknown) => {
      res.writeHead(code, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify(payload));
    };

    try {
      if (req.method === 'GET' && url.pathname === '/api/state') return json(200, getState());
      if (req.method === 'GET' && url.pathname === '/api/clipboard/system') {
        return json(200, { text: await getSystemClipboardText() });
      }
      if (req.method === 'POST') {
        const body = await readJson(req);
        if (url.pathname === '/api/pick') {
          const mode = body.mode === 'folder' ? 'folder' : 'files';
          return json(200, { paths: await pickNativePaths(mode) });
        }
        if (url.pathname === '/api/send') {
          const paths = Array.isArray(body.paths) ? body.paths.map(String) : [];
          const targets = Array.isArray(body.targetDeviceIds) ? body.targetDeviceIds.map(String) : [];
          const transferIds = await agent.sendPaths(paths, targets);
          return json(200, { transferIds });
        }
        if (url.pathname === '/api/pair') {
          agent.initiatePairing(String(body.deviceId || ''));
          return json(200, { ok: true });
        }
        if (url.pathname === '/api/pair/confirm') {
          const ok = agent.confirmPendingPairing(String(body.deviceId || ''), Boolean(body.matched));
          return json(200, { ok });
        }
        if (url.pathname === '/api/offer/decide') {
          const transferId = String(body.transferId || '');
          if (body.accept) {
            const policy = (body.conflictPolicy as 'replace' | 'rename' | 'skip') || 'rename';
            agent.acceptIncomingOffer(transferId, policy);
          } else {
            agent.rejectIncomingOffer(transferId, String(body.reason || 'Declined in desktop GUI'));
          }
          return json(200, { ok: true });
        }
        if (url.pathname === '/api/trust/revoke') {
          agent.revokeTrustedDevice(String(body.deviceId || ''));
          return json(200, { ok: true });
        }
        if (url.pathname === '/api/identity/rotate') {
          const keys = agent.rotateIdentityKeys();
          return json(200, { deviceId: keys.deviceId, fingerprint: keys.fingerprint, keyEpoch: keys.keyEpoch });
        }
        if (url.pathname === '/api/clipboard/send') {
          const sent = agent.sendClipboardToTrustedDevices(String(body.text || ''), undefined, {
            sensitiveAuthorized: Boolean(body.sensitiveAuthorized),
            imageBase64: typeof body.imageBase64 === 'string' ? body.imageBase64 : undefined,
          });
          return json(200, { sent });
        }
        if (url.pathname === '/api/clipboard/clear') {
          agent.clearClipboardHistory();
          return json(200, { ok: true });
        }
        if (url.pathname === '/api/settings') {
          const updated = agent.updateSettings(body as Partial<DesktopSettingsSnapshot>);
          return json(200, updated);
        }
      }
      return json(404, { error: 'Not found' });
    } catch (err) {
      return json(400, { error: err instanceof Error ? err.message : 'Request failed' });
    }
  });

  const wss = new WebSocketServer({ server, path: '/ws' });
  const pushState = () => {
    const raw = JSON.stringify(getState());
    for (const client of wss.clients) {
      if (client.readyState === WebSocket.OPEN) client.send(raw);
    }
  };

  wss.on('connection', (socket, req) => {
    if (!isAllowedHost(req.headers.host)) {
      socket.close(1008, 'Forbidden host');
      return;
    }
    const url = new URL(req.url || '/ws', 'http://127.0.0.1');
    if (url.searchParams.get('token') !== token) {
      socket.close(1008, 'Unauthorized');
      return;
    }
    socket.send(JSON.stringify(getState()));
  });

  const pollTimer = setInterval(pushState, 1200);

  await new Promise<void>((resolve) => server.listen(options?.port ?? 0, '127.0.0.1', resolve));
  const addr = server.address();
  const actualPort = typeof addr === 'object' && addr ? addr.port : 0;
  const guiUrl = `http://127.0.0.1:${actualPort}/`;

  if (options?.openWindow) {
    launchAppWindow(guiUrl);
  }

  return {
    port: actualPort,
    url: guiUrl,
    token,
    close: async () => {
      clearInterval(pollTimer);
      wss.close();
      await new Promise<void>((resolve) => server.close(() => resolve()));
    },
  };
}
