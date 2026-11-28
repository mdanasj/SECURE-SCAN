/* SecureScan frontend. Every data action below calls a real backend API. */
(() => {
  'use strict';

  const TITLES = {
    dashboard: 'Dashboard', sast: 'SAST Scanner', dast: 'DAST Scanner',
    vulnerabilities: 'Vulnerabilities', remediation: 'Remediation',
    reports: 'Reports', history: 'Scan History', demo: 'Demo Lab'
  };

  const state = {
    token: sessionStorage.getItem('securescan.auth') || null,
    user: null,
    view: 'dashboard',
    charts: {},
    sastFindings: [],
    dastFindings: [],
    uploads: [],
    remediations: [],
    currentRemediation: null,
    scans: [],
    demo: null,
    dastPoll: null,
    dastScanId: null
  };

  const $ = (selector, root = document) => root.querySelector(selector);
  const $$ = (selector, root = document) => Array.from(root.querySelectorAll(selector));
  const esc = (value) => String(value == null ? '' : value)
    .replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;').replace(/'/g, '&#39;');
  const fmt = (value) => value ? esc(String(value).replace('T', ' ').slice(0, 19)) : '—';
  const lower = (value) => String(value || '').toLowerCase();

  class ApiError extends Error {
    constructor(message, status) { super(message); this.status = status; }
  }

  async function api(path, options = {}, asBlob = false) {
    const headers = new Headers(options.headers || {});
    if (state.token) headers.set('Authorization', state.token);
    const body = options.body;
    if (body && !(body instanceof FormData) && typeof body !== 'string') {
      headers.set('Content-Type', 'application/json');
    }
    let response;
    try {
      response = await fetch(path, { ...options, headers, body: body && typeof body === 'object'
        && !(body instanceof FormData) ? JSON.stringify(body) : body });
    } catch (error) {
      throw new ApiError('Cannot reach the SecureScan API: ' + error.message, 0);
    }
    if (response.status === 401 && !path.includes('/auth/me')) {
      showLogin('Session expired. Sign in again.');
      throw new ApiError('Authentication required', 401);
    }
    if (!response.ok) {
      let message = 'Request failed (' + response.status + ')';
      try {
        const payload = await response.json();
        message = payload.message || payload.error || message;
      } catch (_) { /* non-JSON error */ }
      throw new ApiError(message, response.status);
    }
    if (asBlob) return response.blob();
    if (response.status === 204) return null;
    return response.json();
  }

  function toast(message, kind = '') {
    const el = document.createElement('div');
    el.className = 'toast ' + kind;
    el.textContent = message;
    $('#toastStack').appendChild(el);
    setTimeout(() => el.remove(), 4200);
  }

  function showLogin(message) {
    if (message) $('#loginError').textContent = message;
    $('#loginError').hidden = !message;
    $('#loginOverlay').hidden = false;
    $('#appShell').hidden = true;
  }

  function showApp() {
    $('#loginOverlay').hidden = true;
    $('#appShell').hidden = false;
  }

  async function authenticate(username, password) {
    const raw = 'Basic ' + btoa(username + ':' + password);
    const probe = await fetch('/api/auth/me', { headers: { Authorization: raw } });
    if (!probe.ok) throw new ApiError('Invalid username or password', probe.status);
    const me = await probe.json();
    state.token = raw;
    state.user = me;
    sessionStorage.setItem('securescan.auth', raw);
    $('#userChip').lastElementChild.textContent = me.username || username;
    $('.avatar').textContent = (me.username || username).charAt(0).toUpperCase();
    showApp();
    setView('dashboard');
  }

  function setView(view) {
    if (!TITLES[view]) return;
    state.view = view;
    $$('.nav-item').forEach(btn => btn.classList.toggle('active', btn.dataset.view === view));
    $$('.view').forEach(section => section.classList.toggle('active', section.id === 'view-' + view));
    $('#viewTitle').textContent = TITLES[view];
    $('#sidebar').classList.remove('open');
    const loaders = {
      dashboard: loadDashboard, sast: loadSast, dast: loadDast,
      vulnerabilities: loadVulnerabilities, remediation: loadRemediations,
      reports: loadReports, history: loadHistory, demo: loadDemo
    };
    loaders[view]().catch(err => toast(err.message, 'error'));
  }

  function badge(value, kind) {
    const bucket = kind || lower(value);
    return `<span class="badge ${esc(bucket)}">${esc(String(value || '').replaceAll('_', ' '))}</span>`;
  }

  function empty(message) {
    return `<div class="empty-state">${esc(message)}</div>`;
  }

  function kpi(label, value, note, accent) {
    return `<article class="kpi" style="--accent:${accent}">
      <div class="kpi-label">${esc(label)}</div>
      <div class="kpi-value">${esc(value)}</div>
      <div class="kpi-note">${esc(note)}</div>
    </article>`;
  }

  function detail(label, value) {
    return `<div class="detail"><small>${esc(label)}</small><span>${value}</span></div>`;
  }

  function scanStatusBadge(status) {
    const map = { COMPLETED: 'green', RUNNING: 'cyan', PENDING: 'violet', FAILED: 'critical', CANCELLED: 'neutral' };
    return badge(status, map[status] || 'neutral');
  }

  async function loadDashboard() {
    const stats = await api('/api/dashboard/stats');
    $('#kpiGrid').innerHTML = [
      kpi('Total scans', stats.totalScans, stats.completedScans + ' completed', '#22d3ee'),
      kpi('Vulnerabilities', stats.totalVulnerabilities, stats.open + ' open · ' + stats.inProgress + ' in progress', '#fb7185'),
      kpi('Security score', stats.securityScore + '/100', 'Heuristic weighted score', '#a78bfa'),
      kpi('Remediations', stats.remediationsGenerated, stats.remediationsApproved + ' approved', '#34d399')
    ].join('');

    const distribution = stats.severityDistribution || {};
    makeChart('severityChart', 'doughnut', {
      labels: ['Critical', 'High', 'Medium', 'Low', 'Info'],
      datasets: [{
        data: ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'INFO'].map(k => distribution[k] || 0),
        backgroundColor: ['#fb7185', '#fb923c', '#fbbf24', '#34d399', '#64748b'],
        borderWidth: 0, hoverOffset: 8
      }]
    }, { cutout: '67%' });

    const activity = stats.activity || {};
    makeChart('activityChart', 'line', {
      labels: Object.keys(activity),
      datasets: [{
        label: 'New findings', data: Object.values(activity), borderColor: '#22d3ee',
        backgroundColor: 'rgba(34,211,238,0.16)', fill: true, tension: 0.38,
        pointBackgroundColor: '#a78bfa', pointRadius: 4
      }]
    }, { scales: chartScales() });

    makeChart('sourceChart', 'bar', {
      labels: ['SAST', 'DAST'],
      datasets: [{
        label: 'Findings', data: [stats.sastFindings || 0, stats.dastFindings || 0],
        backgroundColor: ['#22d3ee', '#a78bfa'], borderRadius: 8, barThickness: 46
      }]
    }, { scales: chartScales(), plugins: { legend: { display: false } } });

    $('#recentScans').innerHTML = (stats.recentScans || []).length ? stats.recentScans.map(scan => `
      <div class="list-row">
        <div><strong>${esc(scan.label || scan.target)}</strong><small>${esc(scan.type)} · ${fmt(scan.startedAt)} · ${scan.vulnerabilityCount || 0} findings</small></div>
        <div class="row-actions">${scanStatusBadge(scan.status)}${scan.demo ? badge('DEMO', 'violet') : ''}
          <button class="btn small ghost" data-action="scan-findings" data-id="${scan.id}">Inspect</button></div>
      </div>`).join('') : empty('No scans yet. Run a SAST or DAST scan to populate this view.');

    $('#recentVulnerabilities').innerHTML = (stats.recentVulnerabilities || []).length ? stats.recentVulnerabilities.map(v => `
      <div class="list-row">
        <div><strong>${esc(v.name)}</strong><small class="mono">${esc(v.vulnId)} · ${esc(v.affectedFile || v.targetUrl || '')}</small></div>
        <div class="row-actions">${badge(v.severity)}<button class="btn small ghost" data-action="vuln-detail" data-id="${esc(v.vulnId)}">Detail</button></div>
      </div>`).join('') : empty('No vulnerabilities detected yet.');
  }

  function chartScales() {
    return {
      x: { ticks: { color: '#8fa3bf', font: { size: 10 } }, grid: { color: 'rgba(120,150,190,0.08)' } },
      y: { beginAtZero: true, ticks: { color: '#8fa3bf', precision: 0 }, grid: { color: 'rgba(120,150,190,0.08)' } }
    };
  }

  function makeChart(id, type, data, extra = {}) {
    const canvas = document.getElementById(id);
    if (!canvas || typeof Chart === 'undefined') return;
    if (state.charts[id]) state.charts[id].destroy();
    state.charts[id] = new Chart(canvas, {
      type, data,
      options: {
        responsive: true, maintainAspectRatio: false,
        plugins: { legend: { labels: { color: '#c7d8ee', boxWidth: 12, font: { size: 10 } } } },
        ...extra
      }
    });
  }

  async function loadSast() {
    const [meta, uploads] = await Promise.all([api('/api/sast/languages'), api('/api/sast/uploads')]);
    state.uploads = uploads;
    const select = $('#sastLanguage');
    if (select.options.length <= 1) {
      (meta.languages || []).forEach(language => {
        const option = document.createElement('option');
        option.value = language; option.textContent = language.toUpperCase();
        select.appendChild(option);
      });
    }
    $('#uploadCount').textContent = uploads.length + ' FILES';
    $('#uploadList').innerHTML = uploads.length ? uploads.map(upload => `
      <div class="list-row">
        <div><strong>${esc(upload.originalName)}</strong><small>${esc(upload.language || 'auto')} · ${fmt(upload.uploadDate)} · ${((upload.size || 0) / 1024).toFixed(1)} KB${upload.demo ? ' · DEMO' : ''}</small></div>
        <button class="btn small ghost" data-action="scan-uploaded" data-id="${upload.id}">Scan</button>
      </div>`).join('') : empty('No uploads yet. Upload a file or ZIP to begin.');
    renderVulnTable($('#sastFindings'), state.sastFindings, 'No SAST findings in the current session. Run a scan or inspect history.');
  }

  async function loadDast() {
    const policy = await api('/api/dast/policy');
    const target = policy.allowLocalDemo ? 'http://localhost:' + location.port + '/demo-target/vulnerable' : '';
    if (target && $('#dastTarget').value.includes('/demo-target')) $('#dastTarget').value = target;
    $('#dastPolicy').innerHTML = [
      detail('Authorization', 'Required'), detail('Methods', (policy.methods || []).join(', ')),
      detail('Max redirects', policy.maxRedirects), detail('Connect timeout', policy.connectTimeoutMs + ' ms'),
      detail('Request timeout', policy.requestTimeoutMs + ' ms'),
      detail('Max response', Math.round(policy.maxResponseBytes / 1024) + ' KB'),
      detail('Local demo', policy.allowLocalDemo ? 'Allowed' : 'Blocked'),
      detail('Private targets', policy.allowPrivateTargets ? 'Allowed' : 'Blocked')
    ].join('');
    renderVulnTable($('#dastFindings'), state.dastFindings, 'No DAST findings yet. Validate a target and start a safe scan.');
    if (state.dastScanId) pollDast(state.dastScanId);
  }

  function renderVulnTable(container, findings, emptyText) {
    if (!container) return;
    $('#sastFindingCount').textContent = state.sastFindings.length;
    $('#dastFindingCount').textContent = state.dastFindings.length;
    if (!findings.length) { container.innerHTML = empty(emptyText); return; }
    container.innerHTML = `<table><thead><tr><th>ID</th><th>Finding</th><th>Severity</th><th>Location</th><th>Status</th><th>Action</th></tr></thead><tbody>${findings.map(v => `
      <tr>
        <td class="mono">${esc(v.vulnId)}</td>
        <td><strong>${esc(v.name)}</strong><br><small>${esc(v.category || '')} · ${esc(v.ruleKey || '')}</small></td>
        <td>${badge(v.severity)}</td>
        <td class="mono">${esc(v.affectedFile || v.targetUrl || '—')}${v.lineNumber ? ':' + v.lineNumber : ''}</td>
        <td>${badge(v.status)}</td>
        <td><button class="btn small ghost" data-action="vuln-detail" data-id="${esc(v.vulnId)}">Inspect</button></td>
      </tr>`).join('')}</tbody></table>`;
  }

  async function loadVulnerabilities() {
    const params = new URLSearchParams();
    const q = $('#vulnSearch').value.trim();
    if (q) params.set('q', q);
    ['vulnSeverity:severity', 'vulnSource:source', 'vulnStatus:status', 'vulnDemo:demo'].forEach(pair => {
      const [id, key] = pair.split(':');
      const value = $('#' + id).value;
      if (value) params.set(key, value);
    });
    const findings = await api('/api/vulnerabilities?' + params.toString());
    $('#vulnCount').textContent = findings.length + ' RESULTS';
    if (!findings.length) {
      $('#vulnerabilityTable').innerHTML = empty('No findings match these filters.');
      return;
    }
    $('#vulnerabilityTable').innerHTML = `<table><thead><tr><th>ID</th><th>Finding</th><th>Severity</th><th>Source</th><th>Location</th><th>Status</th><th>Update</th></tr></thead><tbody>${findings.map(v => `
      <tr>
        <td class="mono">${esc(v.vulnId)}</td>
        <td><strong>${esc(v.name)}</strong><br><small>${esc(v.cwe || '')} · ${esc(v.owasp || '')}</small></td>
        <td>${badge(v.severity)}</td><td>${badge(v.source, lower(v.source))}</td>
        <td class="mono">${esc(v.affectedFile || v.targetUrl || '—')}${v.lineNumber ? ':' + v.lineNumber : ''}${v.demo ? ' · DEMO' : ''}</td>
        <td>${badge(v.status)}</td>
        <td><div class="row-actions">
          <button class="btn small ghost" data-action="vuln-detail" data-id="${esc(v.vulnId)}">Detail</button>
          <select data-action="vuln-status" data-id="${esc(v.vulnId)}" aria-label="Update status">
            ${['OPEN', 'IN_PROGRESS', 'FIXED', 'ACCEPTED_RISK'].map(s => `<option ${s === v.status ? 'selected' : ''}>${s}</option>`).join('')}
          </select>
        </div></td>
      </tr>`).join('')}</tbody></table>`;
  }

  async function loadRemediations() {
    const items = await api('/api/remediation');
    state.remediations = items;
    $('#remediationCount').textContent = items.length;
    if (!items.length) {
      $('#remediationList').innerHTML = empty('No remediations generated. Open a finding and choose “Generate fix”.');
      return;
    }
    $('#remediationList').innerHTML = items.map(r => `
      <div class="list-row">
        <div>
          <strong>${esc(r.vulnerabilityName || 'Remediation')} · ${esc(r.affectedFile || 'source')}</strong>
          <small>Fix #${r.id} · ${esc(r.engine || 'RULE_BASED_V1')} · ${r.autoPatched ? 'Auto-patched' : 'Guidance only'} · ${fmt(r.createdAt)}</small>
        </div>
        <div class="row-actions">${badge(r.status, r.status === 'APPROVED' ? 'green' : r.status === 'REJECTED' ? 'critical' : 'violet')}
          <button class="btn small ghost" data-action="remediation-review" data-id="${r.id}">Review diff</button>
          <button class="btn small primary" data-action="remediation-approve" data-id="${r.id}">Approve</button>
          <button class="btn small" data-action="remediation-download" data-id="${r.id}">Download</button>
        </div>
      </div>`).join('');
  }

  async function reviewRemediation(id) {
    const diff = await api('/api/remediation/' + id + '/diff');
    const item = state.remediations.find(r => r.id === Number(id)) || await api('/api/remediation');
    const remediation = Array.isArray(item) ? item.find(r => r.id === Number(id)) : item;
    state.currentRemediation = remediation;
    $('#diffPanel').hidden = false;
    $('#diffMeta').innerHTML = [
      detail('Finding', esc(remediation.vulnerabilityName || '')),
      detail('Status', badge(remediation.status, lower(remediation.status))),
      detail('Mode', remediation.autoPatched ? 'Automatic source rewrite' : 'Manual guidance'),
      detail('Engine', esc(remediation.engine || ''))
    ].join('');
    const left = $('#originalCode'); const right = $('#correctedCode');
    const diffRows = computeDiff(diff.originalCode || '', diff.correctedCode || '');
    left.innerHTML = diffRows.left.map(line => `<span class="${line.cls}">${esc(line.text) || ' '}</span>`).join('\n');
    right.innerHTML = diffRows.right.map(line => `<span class="${line.cls}">${esc(line.text) || ' '}</span>`).join('\n');
    $('#remediationActions').innerHTML = `
      <button class="btn primary" data-action="remediation-approve" data-id="${id}">✓ Approve fix</button>
      <button class="btn danger" data-action="remediation-reject" data-id="${id}">✕ Reject</button>
      <button class="btn ghost" data-action="remediation-download" data-id="${id}">↓ Download corrected source</button>`;
    $('#diffPanel').scrollIntoView({ behavior: 'smooth', block: 'start' });
  }

  function computeDiff(original, corrected) {
    const a = original.split('\n'); const b = corrected.split('\n');
    const left = []; const right = [];
    if (a.length * b.length > 250000) {
      const max = Math.max(a.length, b.length);
      for (let i = 0; i < max; i++) {
        left.push({ text: a[i] ?? '', cls: a[i] === b[i] ? '' : 'line-removed' });
        right.push({ text: b[i] ?? '', cls: a[i] === b[i] ? '' : 'line-added' });
      }
      return { left, right };
    }
    const dp = Array.from({ length: a.length + 1 }, () => new Array(b.length + 1).fill(0));
    for (let i = a.length - 1; i >= 0; i--) {
      for (let j = b.length - 1; j >= 0; j--) {
        dp[i][j] = a[i] === b[j] ? dp[i + 1][j + 1] + 1 : Math.max(dp[i + 1][j], dp[i][j + 1]);
      }
    }
    let i = 0; let j = 0;
    while (i < a.length || j < b.length) {
      if (i < a.length && j < b.length && a[i] === b[j]) {
        left.push({ text: a[i], cls: '' }); right.push({ text: b[j], cls: '' }); i++; j++;
      } else {
        const skipRight = j < b.length ? dp[i][j + 1] : -1;
        const skipLeft = i < a.length ? dp[i + 1][j] : -1;
        if (skipRight >= skipLeft) {
          left.push({ text: '', cls: '' }); right.push({ text: b[j], cls: 'line-added' }); j++;
        } else {
          left.push({ text: a[i], cls: 'line-removed' }); right.push({ text: '', cls: '' }); i++;
        }
      }
    }
    return { left, right };
  }

  async function showVulnerability(reference) {
    const v = await api('/api/vulnerabilities/' + encodeURIComponent(reference));
    let remediation = null;
    try { remediation = await api('/api/remediation/vulnerability/' + encodeURIComponent(reference)); } catch (_) { /* none yet */ }
    $('#detailTitle').textContent = v.name + ' · ' + v.vulnId;
    $('#detailBody').innerHTML = `
      <div class="detail-grid">
        ${detail('Severity', badge(v.severity))}${detail('Status', badge(v.status))}
        ${detail('Source', badge(v.source, lower(v.source)))}${detail('Location', esc(v.affectedFile || v.targetUrl || '—') + (v.lineNumber ? ':' + v.lineNumber : ''))}
        ${detail('CWE', esc(v.cwe || '—'))}${detail('OWASP', esc(v.owasp || '—'))}
        ${detail('Scope', v.demo ? badge('DEMO', 'violet') : 'Real scan')}${detail('Rule', esc(v.ruleKey || '—'))}
      </div>
      <h3>Description</h3><p class="muted">${esc(v.description)}</p>
      <h3>Risk</h3><p class="muted">${esc(v.risk)}</p>
      <h3>Recommendation</h3><p class="muted">${esc(v.recommendation)}</p>
      ${v.evidence ? '<h3>Evidence / code context</h3><pre class="code-block">' + esc(v.evidence) + '</pre>' : ''}
      <div class="button-row">
        <select id="detailStatus">${['OPEN', 'IN_PROGRESS', 'FIXED', 'ACCEPTED_RISK'].map(s => `<option ${s === v.status ? 'selected' : ''}>${s}</option>`).join('')}</select>
        <button class="btn ghost" data-action="detail-status" data-id="${esc(v.vulnId)}">Update status</button>
        <button class="btn primary" data-action="generate-remediation" data-id="${esc(v.vulnId)}">${remediation ? 'Regenerate fix' : 'Generate fix'}</button>
        ${remediation ? `<button class="btn" data-action="remediation-review" data-id="${remediation.id}">Review existing fix</button>` : ''}
      </div>`;
    $('#detailOverlay').hidden = false;
  }

  async function loadReports() {
    state.scans = await api('/api/scans');
    const select = $('#reportScanSelect');
    select.innerHTML = state.scans.map(s => `<option value="${s.id}">SS-${String(s.id).padStart(4, '0')} · ${esc(s.type)} · ${esc(s.label || s.target)} · ${s.vulnerabilityCount || 0} findings</option>`).join('')
      || '<option value="">No scans available</option>';
    if (state.scans.length) await loadReportSummary();
    else $('#reportSummary').innerHTML = empty('Run a scan before generating a report.');
  }

  async function loadReportSummary() {
    const id = $('#reportScanSelect').value;
    if (!id) return;
    const summary = await api('/api/reports/' + id + '/summary');
    const scan = summary.scan;
    $('#reportSummary').innerHTML = [
      detail('Scan', 'SS-' + String(scan.id).padStart(4, '0')), detail('Type', esc(scan.type)),
      detail('Status', scanStatusBadge(scan.status)), detail('Target', esc(scan.label || scan.target)),
      detail('Findings', scan.vulnerabilityCount || 0), detail('Duration', (scan.durationMs || 0) + ' ms'),
      detail('Environment', scan.demo ? badge('DEMO', 'violet') : 'Real scan'),
      detail('PDF', '<a href="' + summary.pdfUrl + '">/api/reports/' + scan.id + '/pdf</a>'),
      detail('CSV', '<a href="' + summary.csvUrl + '">/api/reports/' + scan.id + '/csv</a>')
    ].join('');
  }

  async function downloadReport(format) {
    const id = $('#reportScanSelect').value;
    if (!id) { toast('Select a scan first', 'error'); return; }
    const blob = await api('/api/reports/' + id + '/' + format, {}, true);
    saveBlob(blob, 'securescan-report-' + id + '.' + format);
  }

  function saveBlob(blob, filename) {
    const url = URL.createObjectURL(blob);
    const link = document.createElement('a');
    link.href = url; link.download = filename; document.body.appendChild(link); link.click();
    link.remove(); setTimeout(() => URL.revokeObjectURL(url), 1500);
  }

  async function loadHistory() {
    const params = new URLSearchParams();
    ['historyType:type', 'historyStatus:status', 'historyDemo:demo'].forEach(pair => {
      const [id, key] = pair.split(':');
      if ($('#' + id).value) params.set(key, $('#' + id).value);
    });
    state.scans = await api('/api/scans?' + params.toString());
    $('#historyCount').textContent = state.scans.length;
    if (!state.scans.length) {
      $('#historyTable').innerHTML = empty('No scans match these filters.');
      return;
    }
    $('#historyTable').innerHTML = `<table><thead><tr><th>Scan</th><th>Type</th><th>Target</th><th>Status</th><th>Findings</th><th>Started</th><th>Duration</th><th>Actions</th></tr></thead><tbody>${state.scans.map(s => `
      <tr>
        <td class="mono">SS-${String(s.id).padStart(4, '0')}${s.demo ? ' · DEMO' : ''}</td>
        <td>${badge(s.type, lower(s.type))}</td><td>${esc(s.label || s.target)}</td>
        <td>${scanStatusBadge(s.status)}</td><td>${s.vulnerabilityCount || 0}</td>
        <td>${fmt(s.startedAt)}</td><td>${(s.durationMs || 0)} ms</td>
        <td><div class="row-actions">
          <button class="btn small ghost" data-action="scan-findings" data-id="${s.id}">Findings</button>
          <button class="btn small ghost" data-action="scan-report" data-id="${s.id}">Report</button>
          <button class="btn small danger" data-action="scan-delete" data-id="${s.id}">Delete</button>
        </div></td>
      </tr>`).join('')}</tbody></table>`;
  }

  async function inspectScan(id) {
    const findings = await api('/api/vulnerabilities?scanId=' + id);
    if (state.scans.find(s => s.id === Number(id))?.type === 'DAST'
        || (await api('/api/scans/' + id)).type === 'DAST') {
      state.dastFindings = findings;
      setView('dast');
    } else {
      state.sastFindings = findings;
      setView('sast');
    }
  }

  async function loadDemo() {
    const overview = await api('/api/demo/overview');
    state.demo = overview;
    $('#demoFileCount').textContent = overview.projectFiles.length + ' FILES';
    $('#demoFiles').innerHTML = overview.projectFiles.map(f => `<div class="list-row"><strong class="mono">${esc(f)}</strong><small>Intentionally vulnerable sample</small></div>`).join('');
    $('#demoOverview').innerHTML = [
      detail('Project', esc(overview.projectName)), detail('SAST', esc(overview.sastTarget)),
      detail('DAST target', '<span class="mono">' + esc(overview.dastTargetUrl) + '</span>'),
      detail('Authorization', esc(overview.authorization))
    ].join('');
  }

  async function runSast(form) {
    const data = new FormData(form);
    const button = form.querySelector('button[type="submit"]');
    button.disabled = true; button.textContent = '⏳ Analyzing source…';
    try {
      const scan = await api('/api/sast/scan', { method: 'POST', body: data });
      state.sastFindings = await api('/api/sast/scans/' + scan.id + '/vulnerabilities');
      renderVulnTable($('#sastFindings'), state.sastFindings, '');
      showResult('#sastResult', 'success', `Scan SS-${String(scan.id).padStart(4, '0')} completed: ${scan.vulnerabilityCount} finding(s). ${scan.summary || ''}`);
      toast('SAST scan complete', 'success');
    } finally {
      button.disabled = false; button.textContent = '▶ Run SAST scan';
    }
  }

  async function scanUploaded(id) {
    const upload = state.uploads.find(u => u.id === Number(id));
    const scan = await api('/api/sast/scan/uploaded', {
      method: 'POST',
      body: { uploadId: Number(id), projectName: upload?.originalName || 'Uploaded source', language: upload?.language || '' }
    });
    state.sastFindings = await api('/api/sast/scans/' + scan.id + '/vulnerabilities');
    renderVulnTable($('#sastFindings'), state.sastFindings, '');
    showResult('#sastResult', 'success', `Scan SS-${String(scan.id).padStart(4, '0')} completed: ${scan.vulnerabilityCount} finding(s).`);
  }

  async function validateDast() {
    try {
      const result = await api('/api/dast/validate', {
        method: 'POST', body: { target: $('#dastTarget').value.trim() }
      });
      showResult('#dastValidation', 'success', `${result.scopeNote} Normalized target: ${result.normalizedUrl}${result.demoTarget ? ' (bundled demo endpoint)' : ''}. ${result.checks}.`);
    } catch (error) {
      showResult('#dastValidation', 'error', error.message);
    }
  }

  async function startDast(request) {
    const scan = await api('/api/dast/scan', { method: 'POST', body: request });
    state.dastScanId = scan.id;
    $('#dastProgressPanel').hidden = false;
    showResult('#dastValidation', 'success', `Scan SS-${String(scan.id).padStart(4, '0')} queued. Target: ${scan.target}`);
    toast('DAST scan started', 'success');
    pollDast(scan.id);
  }

  function pollDast(id) {
    if (state.dastPoll) clearTimeout(state.dastPoll);
    const tick = async () => {
      try {
        const scan = await api('/api/dast/scans/' + id);
        const progress = scan.progress || 5;
        $('#dastProgressFill').style.width = progress + '%';
        $('#dastProgressTag').textContent = scan.status;
        $('#dastProgressTitle').textContent = scan.status === 'COMPLETED'
          ? 'Dynamic scan completed' : 'Dynamic scan · ' + scan.status;
        $('#dastProgressText').textContent = `${scan.target} · ${scan.vulnerabilityCount || 0} findings · ${scan.summary || ''}`;
        if (['COMPLETED', 'FAILED', 'CANCELLED'].includes(scan.status)) {
          state.dastFindings = await api('/api/dast/scans/' + id + '/vulnerabilities');
          renderVulnTable($('#dastFindings'), state.dastFindings, '');
          state.dastScanId = null;
          loadDashboard().catch(() => {});
          loadHistory().catch(() => {});
          return;
        }
        state.dastPoll = setTimeout(tick, 900);
      } catch (error) {
        if (error.status !== 401) $('#dastProgressText').textContent = error.message;
      }
    };
    tick();
  }

  async function demoAction(kind) {
    const button = $('#' + kind);
    button.disabled = true;
    try {
      if (kind === 'demoSast') {
        const scan = await api('/api/demo/sast-scan', { method: 'POST' });
        state.sastFindings = await api('/api/sast/scans/' + scan.id + '/vulnerabilities');
        showResult('#demoResult', 'success', `Demo SAST generated ${scan.vulnerabilityCount} labelled findings. Open SAST Scanner to review them.`);
      } else if (kind === 'demoDast') {
        await startDast({ target: state.demo?.dastTargetUrl || 'http://localhost:' + location.port + '/demo-target/vulnerable', label: 'Controlled demo target', authorized: true });
        showResult('#demoResult', 'success', 'Demo DAST scan started against the bundled local endpoint. Track it in DAST Scanner.');
      } else {
        const result = await api('/api/demo/reset', { method: 'POST' });
        showResult('#demoResult', 'success', `Removed ${result.deletedScans} demo scan(s) and ${result.deletedVulnerabilities} finding(s).`);
        state.sastFindings = []; state.dastFindings = [];
      }
      toast('Demo action completed', 'success');
    } finally { button.disabled = false; }
  }

  function showResult(selector, kind, message) {
    const el = $(selector);
    el.className = 'result-banner ' + kind;
    el.textContent = message;
    el.hidden = false;
  }

  async function handleAction(action, id, element) {
    try {
      switch (action) {
        case 'vuln-detail': await showVulnerability(id); break;
        case 'generate-remediation': {
          const remediation = await api('/api/remediation/generate', { method: 'POST', body: { vulnerabilityId: id } });
          $('#detailOverlay').hidden = true;
          await loadRemediations();
          state.remediations = await api('/api/remediation');
          await reviewRemediation(remediation.id);
          toast('Remediation generated', 'success');
          break;
        }
        case 'detail-status': {
          const status = $('#detailStatus').value;
          await api('/api/vulnerabilities/' + encodeURIComponent(id) + '/status', { method: 'PATCH', body: { status } });
          toast('Status updated to ' + status, 'success');
          await showVulnerability(id);
          loadDashboard().catch(() => {}); loadVulnerabilities().catch(() => {});
          break;
        }
        case 'vuln-status': {
          await api('/api/vulnerabilities/' + encodeURIComponent(id) + '/status', { method: 'PATCH', body: { status: element.value } });
          toast('Status updated to ' + element.value, 'success');
          loadVulnerabilities().catch(() => {});
          break;
        }
        case 'remediation-review': await reviewRemediation(id); break;
        case 'remediation-approve': {
          await api('/api/remediation/' + id + '/approve', { method: 'POST' });
          toast('Fix approved', 'success'); await loadRemediations();
          if ($('#diffPanel').hidden === false) await reviewRemediation(id);
          loadDashboard().catch(() => {});
          break;
        }
        case 'remediation-reject': {
          await api('/api/remediation/' + id + '/reject', { method: 'POST' });
          toast('Fix rejected', 'success'); await loadRemediations();
          if ($('#diffPanel').hidden === false) await reviewRemediation(id);
          break;
        }
        case 'remediation-download': {
          const items = state.remediations.length ? state.remediations : await api('/api/remediation');
          const item = items.find(r => r.id === Number(id));
          const blob = await api('/api/remediation/' + id + '/download', {}, true);
          saveBlob(blob, item?.patchFileName || 'fixed-source.txt');
          toast('Corrected source downloaded', 'success');
          break;
        }
        case 'scan-uploaded': await scanUploaded(id); break;
        case 'scan-findings': await inspectScan(id); break;
        case 'scan-report': {
          await loadReports();
          $('#reportScanSelect').value = id;
          await loadReportSummary();
          setView('reports');
          break;
        }
        case 'scan-delete': {
          if (!confirm('Delete scan SS-' + String(id).padStart(4, '0') + ' and its findings?')) return;
          await api('/api/scans/' + id, { method: 'DELETE' });
          toast('Scan deleted', 'success');
          loadHistory().catch(() => {}); loadDashboard().catch(() => {});
          break;
        }
        default: break;
      }
    } catch (error) {
      if (error.status !== 401) toast(error.message, 'error');
    }
  }

  function bind() {
    $('#loginForm').addEventListener('submit', async event => {
      event.preventDefault();
      $('#loginError').hidden = true;
      try {
        await authenticate($('#loginUser').value.trim(), $('#loginPassword').value);
      } catch (error) { showLogin(error.message); }
    });

    document.addEventListener('click', event => {
      const nav = event.target.closest('[data-view]');
      if (nav) { setView(nav.dataset.view); return; }
      const action = event.target.closest('[data-action]');
      if (action && action.tagName !== 'SELECT') {
        event.preventDefault();
        handleAction(action.dataset.action, action.dataset.id, action);
      }
    });

    document.addEventListener('change', event => {
      const select = event.target.closest('select[data-action="vuln-status"]');
      if (select) handleAction('vuln-status', select.dataset.id, select);
    });

    $('#mobileMenu').addEventListener('click', () => $('#sidebar').classList.toggle('open'));
    $('#closeDetail').addEventListener('click', () => { $('#detailOverlay').hidden = true; });
    $('#detailOverlay').addEventListener('click', event => {
      if (event.target.id === 'detailOverlay') $('#detailOverlay').hidden = true;
    });
    $('#closeDiff').addEventListener('click', () => { $('#diffPanel').hidden = true; });

    $('#refreshDashboard').addEventListener('click', () => loadDashboard().catch(e => toast(e.message, 'error')));
    $('#refreshSastMeta').addEventListener('click', () => loadSast().catch(e => toast(e.message, 'error')));
    $('#refreshDastPolicy').addEventListener('click', () => loadDast().catch(e => toast(e.message, 'error')));
    $('#refreshVulnerabilities').addEventListener('click', () => loadVulnerabilities().catch(e => toast(e.message, 'error')));
    $('#refreshRemediations').addEventListener('click', () => loadRemediations().catch(e => toast(e.message, 'error')));
    $('#refreshReportScans').addEventListener('click', () => loadReports().catch(e => toast(e.message, 'error')));
    $('#refreshHistory').addEventListener('click', () => loadHistory().catch(e => toast(e.message, 'error')));
    $('#refreshDemo').addEventListener('click', () => loadDemo().catch(e => toast(e.message, 'error')));

    $('#sastForm').addEventListener('submit', event => { event.preventDefault(); runSast(event.currentTarget).catch(e => toast(e.message, 'error')); });
    const zone = $('#sastDropZone');
    ['dragenter', 'dragover'].forEach(name => zone.addEventListener(name, event => { event.preventDefault(); zone.classList.add('dragover'); }));
    ['dragleave', 'drop'].forEach(name => zone.addEventListener(name, event => { event.preventDefault(); zone.classList.remove('dragover'); }));
    zone.addEventListener('drop', event => { if (event.dataTransfer.files.length) $('#sastFile').files = event.dataTransfer.files; });

    $('#validateTarget').addEventListener('click', validateDast);
    $('#dastForm').addEventListener('submit', event => {
      event.preventDefault();
      if (!$('#dastAuthorized').checked) {
        showResult('#dastValidation', 'error', 'Confirm authorization before starting a dynamic scan.');
        return;
      }
      startDast({
        target: $('#dastTarget').value.trim(),
        label: $('#dastLabel').value.trim() || $('#dastTarget').value.trim(),
        authorized: true
      }).catch(e => showResult('#dastValidation', 'error', e.message));
    });

    $('#applyVulnFilters').addEventListener('click', () => loadVulnerabilities().catch(e => toast(e.message, 'error')));
    $('#vulnSearch').addEventListener('keydown', event => {
      if (event.key === 'Enter') { setView('vulnerabilities'); }
    });
    let searchTimer;
    $('#globalSearch').addEventListener('input', event => {
      clearTimeout(searchTimer);
      searchTimer = setTimeout(() => {
        $('#vulnSearch').value = event.target.value;
        setView('vulnerabilities');
      }, 350);
    });

    $('#applyHistoryFilters').addEventListener('click', () => loadHistory().catch(e => toast(e.message, 'error')));
    $('#reportScanSelect').addEventListener('change', () => loadReportSummary().catch(e => toast(e.message, 'error')));
    $('#loadReportSummary').addEventListener('click', () => loadReportSummary().catch(e => toast(e.message, 'error')));
    $('#downloadPdf').addEventListener('click', () => downloadReport('pdf').catch(e => toast(e.message, 'error')));
    $('#downloadCsv').addEventListener('click', () => downloadReport('csv').catch(e => toast(e.message, 'error')));

    $('#demoSast').addEventListener('click', () => demoAction('demoSast').catch(e => toast(e.message, 'error')));
    $('#demoDast').addEventListener('click', () => demoAction('demoDast').catch(e => toast(e.message, 'error')));
    $('#demoReset').addEventListener('click', () => demoAction('demoReset').catch(e => toast(e.message, 'error')));
  }

  async function boot() {
    bind();
    if (!state.token) { showLogin(); return; }
    try {
      const me = await api('/api/auth/me');
      state.user = me;
      $('#userChip').lastElementChild.textContent = me.username || 'admin';
      $('.avatar').textContent = (me.username || 'admin').charAt(0).toUpperCase();
      showApp();
      setView('dashboard');
    } catch (_) {
      state.token = null;
      sessionStorage.removeItem('securescan.auth');
      showLogin();
    }
  }

  boot();
})();
