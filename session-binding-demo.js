/**
 * Session Binding Demo Server - IP & ASN Modes
 *
 * Run: node session-binding-demo.js
 * Then open: http://localhost:3000
 */

const http = require('http');
const crypto = require('crypto');
const {
  createSessionBindingMiddleware,
  getClientIP,
  clearBinding,
  _internal: { asnProviders },
} = require('./session-binding-middleware');

// Simple in-memory session store
const sessions = new Map();
const SESSION_COOKIE = 'demo_session';

// Active binding mode (can be changed at runtime)
let activeMode = 'ip';

// Parse cookies from request
function parseCookies(req) {
  const cookies = {};
  const header = req.headers.cookie || '';
  header.split(';').forEach(cookie => {
    const [name, value] = cookie.trim().split('=');
    if (name && value) cookies[name] = value;
  });
  return cookies;
}

// Session middleware
function sessionMiddleware(req, res, next) {
  const cookies = parseCookies(req);
  let sessionId = cookies[SESSION_COOKIE];

  if (sessionId && sessions.has(sessionId)) {
    req.session = sessions.get(sessionId);
    req.sessionID = sessionId;
  } else {
    sessionId = crypto.randomBytes(16).toString('hex');
    req.session = {};
    req.sessionID = sessionId;
    sessions.set(sessionId, req.session);
    res.setHeader('Set-Cookie', `${SESSION_COOKIE}=${sessionId}; Path=/; HttpOnly`);
  }

  req.session.destroy = (callback) => {
    sessions.delete(sessionId);
    res.setHeader('Set-Cookie', `${SESSION_COOKIE}=; Path=/; HttpOnly; Max-Age=0`);
    if (callback) callback();
  };

  next();
}

// Shared config
const ipConfig = {
  trustProxy: true,
  ipHeaders: ['x-forwarded-for', 'x-real-ip', 'cf-connecting-ip'],
};

const loggerConfig = {
  info: (...args) => console.log('\x1b[36m[INFO]\x1b[0m', ...args),
  warn: (...args) => console.log('\x1b[33m[WARN]\x1b[0m', ...args),
  error: (...args) => console.log('\x1b[31m[ERROR]\x1b[0m', ...args),
};

// Violation handler
function handleViolation(req, res, next, details) {
  console.log('\x1b[31m[BLOCKED]\x1b[0m Session hijack attempt!');
  console.log(`  Mode: ${details.mode}`);
  console.log(`  Bound IP: ${details.boundIP} -> Request IP: ${details.currentIP}`);
  console.log(`  Bound ASN: ${details.boundASN} -> Request ASN: ${details.currentASN}`);
  console.log(`  Session: ${req.sessionID.slice(0, 8)}...`);

  res.writeHead(403, { 'Content-Type': 'application/json; charset=utf-8' });
  res.end(JSON.stringify({
    error: 'Session binding violation',
    message: details.violationType === 'asn'
      ? 'Network changed (ASN mismatch) - session invalidated'
      : 'IP address changed - session invalidated',
    mode: details.mode,
    violation: details.violationType,
    boundIP: details.boundIP,
    boundASN: details.boundASN,
    yourIP: details.currentIP,
    yourASN: details.currentASN,
  }));
}

// Create middlewares
const ipMiddleware = createSessionBindingMiddleware({
  mode: 'ip',
  violationAction: 'deny',
  ...ipConfig,
  logger: loggerConfig,
  excludePaths: ['/', '/login', '/logout', '/status', '/set-mode', '/lookup-asn'],
  onViolation: handleViolation,
});

const asnMiddleware = createSessionBindingMiddleware({
  mode: 'asn',
  violationAction: 'deny',
  ...ipConfig,
  logger: loggerConfig,
  excludePaths: ['/', '/login', '/logout', '/status', '/set-mode', '/lookup-asn'],
  onViolation: handleViolation,
});

// HTML page
const htmlPage = `
<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8">
  <title>Session Binding Demo - IP & ASN</title>
  <style>
    * { box-sizing: border-box; }
    body { font-family: system-ui, sans-serif; max-width: 900px; margin: 40px auto; padding: 20px; background: #1a1a2e; color: #eee; }
    h1 { color: #00d9ff; margin-bottom: 5px; }
    h3 { margin-top: 0; }
    .subtitle { color: #888; margin-top: 0; }
    .card { background: #16213e; border-radius: 8px; padding: 20px; margin: 20px 0; border: 1px solid #0f3460; }
    .status { padding: 12px 15px; border-radius: 4px; margin: 10px 0; font-family: monospace; line-height: 1.6; font-size: 13px; }
    .status.bound { background: #0a3d2a; border: 1px solid #00ff88; }
    .status.unbound { background: #3d2a0a; border: 1px solid #ff8800; }
    button { background: #00d9ff; color: #1a1a2e; border: none; padding: 10px 20px; border-radius: 4px; cursor: pointer; font-weight: bold; margin: 5px; }
    button:hover { background: #00b8d9; }
    button.danger { background: #ff4757; color: white; }
    button.secondary { background: #6c757d; color: white; }
    button.active { background: #00ff88; color: #1a1a2e; }
    .mode-switch { display: flex; gap: 10px; margin-bottom: 15px; }
    .mode-switch button { flex: 1; padding: 15px; font-size: 16px; }
    .info { color: #888; font-size: 14px; margin: 8px 0; }
    .info strong { color: #00d9ff; }
    #log { height: 180px; overflow-y: auto; background: #0f0f1a; padding: 10px; border-radius: 4px; font-family: monospace; font-size: 12px; }
    .log-entry { margin: 4px 0; }
    .log-entry.error { color: #ff4757; }
    .log-entry.success { color: #00ff88; }
    .log-entry.warn { color: #ffc107; }
    .modal-overlay { display: none; position: fixed; top: 0; left: 0; right: 0; bottom: 0; background: rgba(0,0,0,0.7); z-index: 1000; align-items: center; justify-content: center; }
    .modal-overlay.show { display: flex; }
    .modal { background: #16213e; border-radius: 12px; padding: 24px; width: 90%; max-width: 400px; border: 1px solid #0f3460; box-shadow: 0 20px 60px rgba(0,0,0,0.5); }
    .modal h3 { margin: 0 0 8px 0; color: #00d9ff; }
    .modal p { margin: 0 0 16px 0; color: #888; font-size: 14px; }
    .modal input { width: 100%; padding: 12px; border-radius: 6px; border: 1px solid #0f3460; background: #0f0f1a; color: #eee; font-size: 16px; margin-bottom: 16px; }
    .modal input:focus { outline: none; border-color: #00d9ff; }
    .modal-buttons { display: flex; gap: 10px; justify-content: flex-end; }
    .modal-buttons button { min-width: 80px; }
    .modal-result { margin-top: 16px; padding: 12px; background: #0f0f1a; border-radius: 6px; font-family: monospace; font-size: 13px; display: none; }
    .modal-result.show { display: block; }
    .modal-result.success { border-left: 3px solid #00ff88; }
    .modal-result.error { border-left: 3px solid #ff4757; }
    .modal-result .asn-num { color: #00d9ff; font-size: 18px; font-weight: bold; }
    .modal-result .asn-org { color: #888; }
    table { width: 100%; border-collapse: collapse; margin: 10px 0; font-size: 14px; }
    th, td { padding: 8px 12px; text-align: left; border-bottom: 1px solid #0f3460; }
    th { color: #00d9ff; font-weight: normal; }
    .grid { display: grid; grid-template-columns: 1fr 1fr; gap: 20px; }
    .grid .card { margin: 0; }
    @media (max-width: 700px) { .grid { grid-template-columns: 1fr; } }
  </style>
</head>
<body>
  <h1>Session Binding Demo</h1>
  <p class="subtitle">IP vs ASN binding for session security (like Okta)</p>

  <div class="card">
    <h3>Binding Mode</h3>
    <div class="mode-switch">
      <button id="btn-ip" class="active" onclick="setMode('ip')">IP Binding</button>
      <button id="btn-asn" onclick="setMode('asn')">ASN Binding</button>
    </div>
    <p class="info" id="mode-desc"><strong>IP Binding:</strong> Session tied to exact IP. Any IP change = blocked.</p>
  </div>

  <div class="card">
    <h3>Session Status</h3>
    <div id="status" class="status unbound">Loading...</div>
  </div>

  <div class="card">
    <h3>Actions</h3>
    <button onclick="login()">Login</button>
    <button onclick="accessProtected()">Access Protected</button>
    <button onclick="logout()" class="danger">Logout</button>
    <br><br>
    <button onclick="simulateSameASN()" class="danger">Spoof: Same ASN</button>
    <button onclick="simulateDiffASN()" class="danger">Spoof: Different ASN</button>
    <button onclick="resetSpoof()" class="secondary">Reset IP</button>
    <button onclick="lookupASN()" class="secondary">Lookup ASN</button>
  </div>

  <div class="grid">
    <div class="card">
      <h3>IP Binding</h3>
      <table>
        <tr><th>Scenario</th><th>Result</th></tr>
        <tr><td>Same IP</td><td style="color:#00ff88">Allowed</td></tr>
        <tr><td>Different IP, same ASN</td><td style="color:#ff4757">Blocked</td></tr>
        <tr><td>Different IP, different ASN</td><td style="color:#ff4757">Blocked</td></tr>
      </table>
      <p class="info">Strictest - requires exact IP match</p>
    </div>
    <div class="card">
      <h3>ASN Binding</h3>
      <table>
        <tr><th>Scenario</th><th>Result</th></tr>
        <tr><td>Same IP</td><td style="color:#00ff88">Allowed</td></tr>
        <tr><td>Different IP, same ASN</td><td style="color:#00ff88">Allowed</td></tr>
        <tr><td>Different IP, different ASN</td><td style="color:#ff4757">Blocked</td></tr>
      </table>
      <p class="info">Lenient - allows IP changes within same ISP</p>
    </div>
  </div>

  <div class="card">
    <h3>Log</h3>
    <div id="log"></div>
  </div>

  <div class="modal-overlay" id="asnModal">
    <div class="modal">
      <h3>ASN Lookup</h3>
      <p>Enter an IP address to find its Autonomous System Number</p>
      <input type="text" id="asnInput" placeholder="e.g. 8.8.8.8" value="8.8.8.8" autocomplete="off" />
      <div class="modal-buttons">
        <button class="secondary" onclick="closeAsnModal()">Cancel</button>
        <button onclick="doAsnLookup()">Lookup</button>
      </div>
      <div class="modal-result" id="asnResult">
        <div class="asn-num" id="asnNum"></div>
        <div class="asn-org" id="asnOrg"></div>
      </div>
    </div>
  </div>

  <script>
    let currentMode = 'ip';
    let lastSpoofedIP = null;

    function log(msg, type = 'info') {
      const el = document.getElementById('log');
      const d = document.createElement('div');
      d.className = 'log-entry ' + type;
      d.textContent = new Date().toLocaleTimeString() + ' - ' + msg;
      el.appendChild(d);
      el.scrollTop = el.scrollHeight;
    }

    async function setMode(mode) {
      currentMode = mode;
      document.getElementById('btn-ip').className = mode === 'ip' ? 'active' : '';
      document.getElementById('btn-asn').className = mode === 'asn' ? 'active' : '';
      document.getElementById('mode-desc').innerHTML = mode === 'ip'
        ? '<strong>IP Binding:</strong> Session tied to exact IP. Any IP change = blocked.'
        : '<strong>ASN Binding:</strong> Session tied to network (ASN). IP can change within same ISP.';
      await fetch('/set-mode', { method: 'POST', headers: {'Content-Type': 'application/json'}, body: JSON.stringify({mode}) });
      log('Switched to ' + mode.toUpperCase() + ' mode', 'warn');
      fetchStatus();
    }

    async function fetchStatus() {
      try {
        const res = await fetch('/status');
        const data = await res.json();
        currentMode = data.mode;
        document.getElementById('btn-ip').className = data.mode === 'ip' ? 'active' : '';
        document.getElementById('btn-asn').className = data.mode === 'asn' ? 'active' : '';

        const el = document.getElementById('status');
        if (data.isLoggedIn) {
          el.className = 'status bound';
          el.innerHTML = '<strong>Logged In (' + data.mode.toUpperCase() + ' mode)</strong><br>' +
            'Your IP: ' + data.ip + '<br>' +
            (data.binding?.ip ? 'Bound IP: ' + data.binding.ip + '<br>' : '') +
            (data.binding?.asn ? 'Bound ASN: ' + data.binding.asn + '<br>' : '') +
            (data.yourASN ? 'Your ASN: ' + data.yourASN + '<br>' : '') +
            'Session: ' + data.sessionId?.slice(0,8) + '...';
        } else {
          el.className = 'status unbound';
          el.innerHTML = '<strong>Not Logged In</strong><br>IP: ' + data.ip + '<br>Session: ' + data.sessionId?.slice(0,8) + '...';
        }
      } catch(e) { log('Status error: ' + e.message, 'error'); }
    }

    async function login() {
      lastSpoofedIP = null; // Reset spoof on login
      log('Logging in (' + currentMode.toUpperCase() + ' mode)...');
      try {
        const res = await fetch('/login', { method: 'POST' });
        const data = await res.json();
        let msg = 'Logged in! Bound to ';
        if (data.boundIP) msg += 'IP: ' + data.boundIP;
        if (data.boundASN) msg += (data.boundIP ? ', ' : '') + 'ASN: ' + data.boundASN;
        log(msg, 'success');
        fetchStatus();
      } catch(e) { log('Login error: ' + e.message, 'error'); }
    }

    async function logout() {
      await fetch('/logout', { method: 'POST' });
      log('Logged out', 'success');
      fetchStatus();
    }

    async function accessProtected() {
      const ip = lastSpoofedIP || (currentMode === 'asn' ? '98.45.67.89' : null);
      log('Accessing protected route' + (ip ? ' as ' + ip : '') + '...');
      try {
        const headers = ip ? { 'X-Forwarded-For': ip } : {};
        const res = await fetch('/protected', { headers });
        const data = await res.json();
        log(res.ok ? 'Access granted!' : 'BLOCKED: ' + data.message, res.ok ? 'success' : 'error');
      } catch(e) { log('Error: ' + e.message, 'error'); }
    }

    async function simulateSameASN() {
      // Different Comcast IP (AS7922) - same ASN as simulated login
      lastSpoofedIP = '73.15.200.100';
      log('Set spoofed IP: 73.15.200.100 (Comcast AS7922 - SAME ASN as login)', 'warn');
    }

    async function simulateDiffASN() {
      // Google IP (AS15169) - definitely different ASN
      lastSpoofedIP = '8.8.8.8';
      log('Set spoofed IP: 8.8.8.8 (Google AS15169 - DIFFERENT ASN)', 'warn');
    }

    function resetSpoof() {
      lastSpoofedIP = null;
      log('Reset to original IP', 'warn');
    }

    function lookupASN() {
      document.getElementById('asnModal').classList.add('show');
      document.getElementById('asnInput').focus();
      document.getElementById('asnInput').select();
      document.getElementById('asnResult').classList.remove('show', 'success', 'error');
    }

    function closeAsnModal() {
      document.getElementById('asnModal').classList.remove('show');
    }

    async function doAsnLookup() {
      const ip = document.getElementById('asnInput').value.trim();
      if (!ip) return;

      const resultEl = document.getElementById('asnResult');
      const numEl = document.getElementById('asnNum');
      const orgEl = document.getElementById('asnOrg');

      numEl.textContent = 'Looking up...';
      orgEl.textContent = '';
      resultEl.classList.remove('success', 'error');
      resultEl.classList.add('show');

      try {
        const res = await fetch('/lookup-asn?ip=' + encodeURIComponent(ip));
        const data = await res.json();

        if (data.error) {
          numEl.textContent = 'Error';
          orgEl.textContent = data.error;
          resultEl.classList.add('error');
          log('ASN lookup failed: ' + data.error, 'error');
        } else {
          numEl.textContent = 'AS' + data.asn;
          orgEl.textContent = data.org || 'Unknown organization';
          resultEl.classList.add('success');
          log(ip + ' -> AS' + data.asn + ' (' + data.org + ')', 'success');
        }
      } catch(e) {
        numEl.textContent = 'Error';
        orgEl.textContent = e.message;
        resultEl.classList.add('error');
        log('ASN lookup error: ' + e.message, 'error');
      }
    }

    // Handle Enter key in modal input
    document.addEventListener('DOMContentLoaded', () => {
      document.getElementById('asnInput').addEventListener('keydown', (e) => {
        if (e.key === 'Enter') doAsnLookup();
        if (e.key === 'Escape') closeAsnModal();
      });
      document.getElementById('asnModal').addEventListener('click', (e) => {
        if (e.target.id === 'asnModal') closeAsnModal();
      });
    });

    fetchStatus();
  </script>
</body>
</html>
`;

// Parse JSON body
async function parseBody(req) {
  return new Promise((resolve) => {
    let body = '';
    req.on('data', chunk => body += chunk);
    req.on('end', () => {
      try { resolve(JSON.parse(body)); }
      catch { resolve({}); }
    });
  });
}

// Request handler
const server = http.createServer((req, res) => {
  sessionMiddleware(req, res, async () => {
    const url = new URL(req.url, `http://${req.headers.host}`);
    const path = url.pathname;
    req.path = path;

    const clientIP = getClientIP(req, ipConfig) || req.socket.remoteAddress;

    // Home
    if (path === '/' && req.method === 'GET') {
      res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
      res.end(htmlPage);
      return;
    }

    // Set mode
    if (path === '/set-mode' && req.method === 'POST') {
      const body = await parseBody(req);
      if (body.mode === 'ip' || body.mode === 'asn') {
        activeMode = body.mode;
        console.log(`\x1b[33m[MODE]\x1b[0m Switched to ${activeMode.toUpperCase()} binding`);
      }
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ mode: activeMode }));
      return;
    }

    // Status
    if (path === '/status' && req.method === 'GET') {
      let yourASN = null;
      // Lookup current ASN if in ASN mode
      if (activeMode === 'asn' && clientIP && !clientIP.startsWith('::') && !clientIP.startsWith('127.')) {
        try {
          const info = await asnProviders.ipapi(clientIP);
          yourASN = info.asn;
        } catch {}
      }

      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({
        ip: clientIP,
        sessionId: req.sessionID,
        mode: activeMode,
        isLoggedIn: !!req.session.user,
        yourASN,
        binding: req.session.__session_binding_created_at ? {
          ip: req.session.__session_bound_ip,
          asn: req.session.__session_bound_asn,
          createdAt: req.session.__session_binding_created_at,
        } : null,
      }));
      return;
    }

    // Login
    if (path === '/login' && req.method === 'POST') {
      req.session.user = { id: 1, name: 'Demo User' };
      req.session.__session_binding_created_at = Date.now();

      let boundIP = clientIP;
      let boundASN = null;

      // Check if private IP
      const isPrivate = !clientIP || clientIP.startsWith('::') || clientIP.startsWith('127.') ||
                        clientIP.startsWith('10.') || clientIP.startsWith('192.168.') ||
                        /^172\.(1[6-9]|2\d|3[01])\./.test(clientIP);

      if (activeMode === 'asn') {
        if (isPrivate) {
          // DEMO MODE: Simulate a public IP for better demonstration
          // Use Comcast IP (AS7922) so "Same ASN" test works
          boundIP = '98.45.67.89';
          boundASN = 7922;
          req.session.__session_bound_ip = boundIP;
          req.session.__session_bound_asn = boundASN;
          console.log('\x1b[33m[LOGIN]\x1b[0m Demo mode: Simulating public IP 98.45.67.89 (AS7922 Comcast)');
        } else {
          try {
            const info = await asnProviders.ipapi(clientIP);
            boundASN = info.asn;
            req.session.__session_bound_ip = clientIP;
            req.session.__session_bound_asn = boundASN;
          } catch (e) {
            console.log('\x1b[31m[ERROR]\x1b[0m ASN lookup failed:', e.message);
            boundASN = 'UNKNOWN';
            req.session.__session_bound_ip = clientIP;
            req.session.__session_bound_asn = 'UNKNOWN';
          }
        }
      } else {
        // IP mode - use actual IP
        req.session.__session_bound_ip = clientIP;
      }

      console.log(`\x1b[32m[LOGIN]\x1b[0m Session ${req.sessionID.slice(0, 8)}... bound to IP: ${boundIP}, ASN: ${boundASN} (${activeMode} mode)`);

      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ success: true, boundIP, boundASN, mode: activeMode }));
      return;
    }

    // Logout
    if (path === '/logout' && req.method === 'POST') {
      clearBinding(req);
      req.session.destroy(() => {
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ success: true }));
      });
      return;
    }

    // ASN Lookup
    if (path === '/lookup-asn' && req.method === 'GET') {
      const ip = url.searchParams.get('ip');
      if (!ip) {
        res.writeHead(400, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ error: 'Missing ip parameter' }));
        return;
      }
      try {
        const info = await asnProviders.ipapi(ip);
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ ip, asn: info.asn, org: info.asnOrg }));
      } catch (e) {
        res.writeHead(500, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ error: e.message }));
      }
      return;
    }

    // Protected route
    if (path === '/protected') {
      const middleware = activeMode === 'asn' ? asnMiddleware : ipMiddleware;
      middleware(req, res, () => {
        if (!req.session.user) {
          res.writeHead(401, { 'Content-Type': 'application/json' });
          res.end(JSON.stringify({ error: 'Not logged in', message: 'Please login first' }));
          return;
        }
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({
          message: 'Access granted!',
          mode: activeMode,
          user: req.session.user,
          yourIP: clientIP,
          boundIP: req.session.__session_bound_ip,
          boundASN: req.session.__session_bound_asn,
        }));
      });
      return;
    }

    // 404
    res.writeHead(404, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify({ error: 'Not found' }));
  });
});

const PORT = process.env.PORT || 3000;
server.listen(PORT, () => {
  console.log(`
\x1b[36m=========================================\x1b[0m
  Session Binding Demo (IP & ASN)

  Open: \x1b[32mhttp://localhost:${PORT}\x1b[0m

  Modes:
  - IP:  Exact IP match required
  - ASN: Network (ISP) match required
\x1b[36m=========================================\x1b[0m
`);
});
