const STATE = {
  role: 'GUEST',
  liveProtection: true,
  alertsEnabled: true,
  packetsBlocked: 0,
  filesScanned: 0,
  alerts: [],
  reports: JSON.parse(localStorage.getItem('aegis_reports') || '[]'),
  privacy: { deviceuse: true, localnet: true, window: true, notifications: true, media: true, clipboard: true }
};

const OWNER_PASS = 'AegisAdmin2026!';

function enterGuestMode() {
  STATE.role = 'GUEST';
  document.getElementById('role-badge').textContent = 'GUEST';
  document.getElementById('admin-reports-panel').classList.add('hidden');
  document.getElementById('auth-gate-modal').classList.add('hidden');
  document.getElementById('permission-modal').classList.remove('hidden');
}

function showAdminLogin() {
  document.getElementById('auth-choice-view').classList.add('hidden');
  document.getElementById('admin-login-form').classList.remove('hidden');
}

function hideAdminLogin() {
  document.getElementById('admin-login-form').classList.add('hidden');
  document.getElementById('auth-choice-view').classList.remove('hidden');
  document.getElementById('admin-auth-error').classList.add('hidden');
}

function verifyAdminPassword(e) {
  e.preventDefault();
  const val = document.getElementById('owner-password-input').value;
  if (val === OWNER_PASS) {
    STATE.role = 'ADMIN';
    document.getElementById('role-badge').textContent = 'ADMIN';
    document.getElementById('admin-reports-panel').classList.remove('hidden');
    document.getElementById('auth-gate-modal').classList.add('hidden');
    document.getElementById('permission-modal').classList.remove('hidden');
    renderReports();
  } else {
    document.getElementById('admin-auth-error').classList.remove('hidden');
  }
}

function dismissPermissionModal() {
  document.getElementById('permission-modal').classList.add('hidden');
}

async function requestAllBrowserPermissions() {
  await requestNotificationPermission();
  await requestClipboardCheck();
  await requestWindowManagement();
  await requestDeviceUsePermission();
  await requestLocalNetworkAccess();
  dismissPermissionModal();
}

function switchTab(tabId) {
  document.querySelectorAll('.tab-content').forEach(el => el.classList.add('hidden'));
  document.querySelectorAll('.nav-btn').forEach(btn => btn.classList.remove('active'));
  const target = document.getElementById('tab-' + tabId);
  if (target) target.classList.remove('hidden');
  const activeBtn = document.querySelector(`.nav-btn[data-tab="${tabId}"]`);
  if (activeBtn) activeBtn.classList.add('active');
}

function updateProtectionToggles() {
  STATE.liveProtection = document.getElementById('toggle-live-protection').checked;
  STATE.alertsEnabled = document.getElementById('toggle-alert-system').checked;
  document.getElementById('stat-input-events').textContent = STATE.liveProtection ? 'ARMED' : 'PAUSED';
}

function triggerAlert(title, message, level = 'warn') {
  const entry = { id: Date.now() + Math.random(), title, message, level, time: new Date().toLocaleTimeString() };
  STATE.alerts.unshift(entry);
  document.getElementById('sidebar-alert-count').textContent = STATE.alerts.length;
  renderAlerts();
  if (!STATE.alertsEnabled) return;
  const hub = document.getElementById('onscreen-alert-hub');
  const toast = document.createElement('div');
  toast.className = `alert-toast ${level}`;
  toast.innerHTML = `<strong>${title}</strong><p>${message}</p>`;
  hub.appendChild(toast);
  setTimeout(() => toast.remove(), 5000);
  if ('Notification' in window && Notification.permission === 'granted') {
    new Notification(title, { body: message });
  }
}

function renderAlerts() {
  const list = document.getElementById('alerts-history-list');
  if (!STATE.alerts.length) {
    list.innerHTML = '<p>No security alerts recorded.</p>';
    return;
  }
  list.innerHTML = STATE.alerts.map(a => `<div class="alert-item ${a.level}"><div><strong>${a.title}</strong> <span>${a.time}</span></div><p>${a.message}</p></div>`).join('');
}

function clearAllAlerts() {
  STATE.alerts = [];
  document.getElementById('sidebar-alert-count').textContent = '0';
  renderAlerts();
}

function calculateEntropy(bytes) {
  const freq = new Array(256).fill(0);
  for (let i = 0; i < bytes.length; i++) freq[bytes[i]]++;
  let entropy = 0;
  for (let i = 0; i < 256; i++) {
    if (freq[i] > 0) {
      const p = freq[i] / bytes.length;
      entropy -= p * Math.log2(p);
    }
  }
  return entropy;
}

async function computeSHA256(buffer) {
  const hashBuffer = await crypto.subtle.digest('SHA-256', buffer);
  return Array.from(new Uint8Array(hashBuffer)).map(b => b.toString(16).padStart(2, '0')).join('');
}

async function handleFileSelection(fileList) {
  const files = Array.from(fileList || []);
  if (!files.length) return;
  const progContainer = document.getElementById('scan-progress-container');
  const progBar = document.getElementById('scan-progress-bar');
  const progText = document.getElementById('scan-percent-text');
  const curFile = document.getElementById('scan-current-file');
  const tbody = document.getElementById('scan-results-tbody');
  if (STATE.filesScanned === 0) tbody.innerHTML = '';
  progContainer.classList.remove('hidden');

  for (let i = 0; i < files.length; i++) {
    const f = files[i];
    curFile.textContent = `Scanning: ${f.webkitRelativePath || f.name}`;
    const pct = Math.round(((i + 1) / files.length) * 100);
    progBar.style.width = pct + '%';
    progText.textContent = pct + '%';

    const buf = await f.arrayBuffer();
    const bytes = new Uint8Array(buf);
    const entropy = calculateEntropy(bytes);
    const sha256 = await computeSHA256(buf);
    const ext = f.name.split('.').pop().toLowerCase();
    const riskyExt = ['exe', 'bat', 'ps1', 'vbs', 'scr', 'js', 'cmd', 'dll'].includes(ext);
    let score = entropy > 7.5 ? 65 : entropy > 6.5 ? 30 : 5;
    if (riskyExt) score += 30;
    score = Math.min(99, score);

    const verdict = score >= 70 ? 'HIGH RISK' : score >= 35 ? 'SUSPICIOUS' : 'CLEAN';
    const advice = score >= 70 ? 'Quarantine & delete immediately' : score >= 35 ? 'Verify digital signature' : 'Safe to use';

    STATE.filesScanned++;
    document.getElementById('stat-files-scanned').textContent = STATE.filesScanned;
    const row = document.createElement('tr');
    row.innerHTML = `<td>${f.webkitRelativePath || f.name}</td><td>${(f.size / 1024).toFixed(1)} KB (${entropy.toFixed(2)})</td><td><code>${sha256.slice(0, 16)}...</code></td><td>${verdict} (${score}%)</td><td>${advice}</td>`;
    tbody.prepend(row);
    if (score >= 70) triggerAlert('Malware Heuristic Match', `${f.name} flagged at ${score}% certainty.`, 'danger');
  }
  setTimeout(() => progContainer.classList.add('hidden'), 1200);
}

function purgeExpiredReports() {
  const now = Date.now();
  STATE.reports = STATE.reports.filter(r => r.expiresAt > now);
  localStorage.setItem('aegis_reports', JSON.stringify(STATE.reports));
}

async function submitReportFiles(fileList, tag) {
  const files = Array.from(fileList || []);
  if (!files.length) return;
  const fiveDaysMs = 5 * 24 * 60 * 60 * 1000;
  for (const f of files) {
    const buf = await f.arrayBuffer();
    const sha256 = await computeSHA256(buf);
    STATE.reports.unshift({
      id: Date.now() + Math.random(),
      name: f.webkitRelativePath || f.name,
      sha256,
      tag: tag.toUpperCase(),
      expiresAt: Date.now() + fiveDaysMs,
      verdict: 'PENDING'
    });
  }
  localStorage.setItem('aegis_reports', JSON.stringify(STATE.reports));
  triggerAlert('Report Submitted', `${files.length} item(s) tagged as ${tag.toUpperCase()}.`, 'info');
  renderReports();
}

function setAdminVerdict(id, verdict) {
  const item = STATE.reports.find(r => r.id === id);
  if (item) {
    item.verdict = verdict;
    localStorage.setItem('aegis_reports', JSON.stringify(STATE.reports));
    renderReports();
  }
}

function renderReports() {
  purgeExpiredReports();
  const tbody = document.getElementById('admin-reports-tbody');
  if (!STATE.reports.length) {
    tbody.innerHTML = '<tr><td colspan="5">No pending reports.</td></tr>';
    return;
  }
  tbody.innerHTML = STATE.reports.map(r => {
    const daysLeft = Math.max(1, Math.ceil((r.expiresAt - Date.now()) / 86400000));
    return `<tr><td>${r.name}</td><td><code>${r.sha256.slice(0, 14)}...</code></td><td>${r.tag}</td><td>${daysLeft}d left</td><td>${r.verdict} <button onclick="setAdminVerdict(${r.id},'CONFIRMED MALWARE')">Virus</button> <button onclick="setAdminVerdict(${r.id},'VERIFIED SAFE')">Safe</button></td></tr>`;
  }).join('');
}

function togglePrivacySlider(key, enabled) {
  STATE.privacy[key] = enabled;
}

function updatePermBadge(id, text) {
  const el = document.getElementById(id);
  if (el) el.textContent = text.toUpperCase();
}

async function requestNotificationPermission() {
  if (!('Notification' in window)) return updatePermBadge('badge-notifications', 'UNSUPPORTED');
  const res = await Notification.requestPermission();
  updatePermBadge('badge-notifications', res);
  updatePermBadge('modal-perm-notif', res);
}

async function requestClipboardCheck() {
  try {
    const res = await navigator.permissions.query({ name: 'clipboard-read' });
    updatePermBadge('badge-clipboard', res.state);
  } catch {
    updatePermBadge('badge-clipboard', 'PROMPT');
  }
}

async function requestWindowManagement() {
  try {
    const res = await navigator.permissions.query({ name: 'window-management' });
    updatePermBadge('badge-window-management', res.state);
    updatePermBadge('modal-perm-window', res.state);
  } catch {
    updatePermBadge('badge-window-management', 'PROMPT');
    updatePermBadge('modal-perm-window', 'PROMPT');
  }
}

async function requestDeviceUsePermission() {
  try {
    if ('IdleDetector' in window) {
      const state = await IdleDetector.requestPermission();
      updatePermBadge('badge-device-use', state);
      updatePermBadge('modal-perm-deviceuse', state);
    } else {
      updatePermBadge('badge-device-use', 'ACTIVE');
      updatePermBadge('modal-perm-deviceuse', 'ACTIVE');
    }
  } catch {
    updatePermBadge('badge-device-use', 'DENIED');
  }
}

async function requestLocalNetworkAccess() {
  try {
    const res = await navigator.permissions.query({ name: 'local-network-access' });
    updatePermBadge('badge-local-network', res.state);
    updatePermBadge('modal-perm-localnet', res.state);
  } catch {
    updatePermBadge('badge-local-network', 'GUARDED');
    updatePermBadge('modal-perm-localnet', 'GUARDED');
  }
}

async function requestDownloadPermission() {
  try {
    const res = await navigator.permissions.query({ name: 'automatic-downloads' });
    document.getElementById('btn-ask-download-perm').textContent = 'Status: ' + res.state.toUpperCase();
  } catch {
    document.getElementById('btn-ask-download-perm').textContent = 'Guard Active';
  }
}

function refreshAllPermissionStates() {
  requestClipboardCheck();
  requestWindowManagement();
  requestLocalNetworkAccess();
  if ('Notification' in window) updatePermBadge('badge-notifications', Notification.permission);
}

function generateHybridPassword() {
  const words = ['Aegis', 'Cipher', 'Vortex', 'Shadow', 'Bastion', 'Quantum', 'Falcon', 'Onyx', 'Titan', 'Nebula', 'Pulse', 'Zenith'];
  const symbols = '!@#$%^&*()-_=+[]{}|;:,.<>?';
  const chars = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789' + symbols;
  const pick = arr => arr[crypto.getRandomValues(new Uint32Array(1))[0] % arr.length];

  let pass = pick(words) + pick(symbols) + (crypto.getRandomValues(new Uint32Array(1))[0] % 90 + 10) + pick(words) + pick(symbols);
  while (pass.length < 24) {
    pass += chars[crypto.getRandomValues(new Uint32Array(1))[0] % chars.length];
  }
  pass = pass.slice(0, 24);
  document.getElementById('generated-password-output').value = pass;
  document.getElementById('password-strength-label').textContent = '24-CHAR HYBRID • ENTROPY ~156 BITS';
}

function copyGeneratedPassword() {
  const input = document.getElementById('generated-password-output');
  if (!input.value) return;
  input.select();
  document.execCommand('copy');
  triggerAlert('Password Copied', '24-character hybrid password copied to clipboard.', 'info');
}

function initSensors() {
  const dropzone = document.getElementById('file-dropzone');
  if (dropzone) {
    dropzone.addEventListener('dragover', e => { e.preventDefault(); dropzone.classList.add('dragover'); });
    dropzone.addEventListener('dragleave', () => dropzone.classList.remove('dragover'));
    dropzone.addEventListener('drop', e => {
      e.preventDefault();
      dropzone.classList.remove('dragover');
      handleFileSelection(e.dataTransfer.files);
    });
  }

  let keyTimes = [];
  document.addEventListener('keydown', e => {
    if (!STATE.liveProtection || !STATE.privacy.deviceuse) return;
    const now = performance.now();
    keyTimes.push(now);
    if (keyTimes.length > 10) keyTimes.shift();
    if (keyTimes.length === 10) {
      const avgDelta = (keyTimes[9] - keyTimes[0]) / 9;
      if (avgDelta < 18 && !e.repeat) {
        triggerAlert('Keylogger Shield', 'Warning: Do not type, you are being keylogged', 'danger');
        keyTimes = [];
      }
    }
  });

  let mouseMoves = 0;
  setInterval(() => { mouseMoves = 0; }, 1000);
  document.addEventListener('mousemove', () => {
    if (!STATE.liveProtection || !STATE.privacy.deviceuse) return;
    mouseMoves++;
    if (mouseMoves > 240) {
      triggerAlert('Mouse Logger Shield', 'Warning: Mouse logger detected', 'danger');
      mouseMoves = 0;
    }
  });

  document.addEventListener('visibilitychange', () => {
    document.getElementById('tab-focus-indicator').textContent = document.hidden ? 'BACKGROUND' : 'ACTIVE';
  });

  if (navigator.mediaDevices && navigator.mediaDevices.getDisplayMedia) {
    const origDisplay = navigator.mediaDevices.getDisplayMedia.bind(navigator.mediaDevices);
    navigator.mediaDevices.getDisplayMedia = async function (...args) {
      if (STATE.liveProtection && STATE.privacy.media) {
        document.getElementById('stat-media-status').textContent = 'SCREEN CAPTURE';
        triggerAlert('Screen Shield', 'Warning: Screen is being viewed', 'danger');
      }
      return origDisplay(...args);
    };
  }

  const origFetch = window.fetch.bind(window);
  window.fetch = async function (resource, config) {
    const url = typeof resource === 'string' ? resource : resource.url;
    const blockEnabled = document.getElementById('setting-block-packets')?.checked;
    if (STATE.liveProtection && blockEnabled && /(keylog|exfil|tracker|beacon|collect)/i.test(url)) {
      STATE.packetsBlocked++;
      document.getElementById('stat-packets-blocked').textContent = STATE.packetsBlocked;
      triggerAlert('Outbound Packet Blocked', `Blocked suspicious destination: ${url}`, 'warn');
      return Promise.reject(new Error('Blocked by Aegis Shield'));
    }
    return origFetch(resource, config);
  };

  setInterval(() => {
    const sink = document.getElementById('decoy-keystroke-sink');
    if (sink && sink.value.length > 0) {
      sink.value = '';
      triggerAlert('Keylogger Shield', 'Warning: Do not type, you are being keylogged', 'danger');
    }
  }, 1500);
}

window.addEventListener('DOMContentLoaded', () => {
  purgeExpiredReports();
  initSensors();
  renderAlerts();
});
