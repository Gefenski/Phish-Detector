/* ============================================================
   Phish Detector — Frontend application
   ============================================================ */

const state = {
  history: [],
  currentView: 'scanner',
  currentTab: 'url',
};

/* ---------- Particles ---------- */
(function initParticles() {
  const canvas = document.getElementById('particles');
  if (!canvas) return;
  const ctx = canvas.getContext('2d');
  let w, h, particles = [];

  function resize() {
    w = canvas.width = window.innerWidth;
    h = canvas.height = window.innerHeight;
  }
  resize();
  window.addEventListener('resize', resize);

  for (let i = 0; i < 50; i++) {
    particles.push({
      x: Math.random() * w,
      y: Math.random() * h,
      r: Math.random() * 1.5 + 0.5,
      dx: (Math.random() - 0.5) * 0.3,
      dy: (Math.random() - 0.5) * 0.3,
      opacity: Math.random() * 0.3 + 0.05,
    });
  }

  function draw() {
    ctx.clearRect(0, 0, w, h);
    particles.forEach(p => {
      ctx.beginPath();
      ctx.arc(p.x, p.y, p.r, 0, Math.PI * 2);
      ctx.fillStyle = `rgba(56, 189, 248, ${p.opacity})`;
      ctx.fill();
      p.x += p.dx;
      p.y += p.dy;
      if (p.x < 0 || p.x > w) p.dx *= -1;
      if (p.y < 0 || p.y > h) p.dy *= -1;
    });
    requestAnimationFrame(draw);
  }
  draw();
})();

/* ---------- Navigation ---------- */
function switchView(view) {
  state.currentView = view;
  document.querySelectorAll('.view').forEach(v => v.classList.remove('active'));
  document.getElementById('view-' + view).classList.add('active');
  document.querySelectorAll('.nav-btn').forEach(b =>
    b.classList.toggle('active', b.dataset.view === view)
  );
  if (view === 'stats') refreshStats();
  if (view === 'history') renderHistory();
}

function switchScanTab(type) {
  state.currentTab = type;
  document.querySelectorAll('.scan-tab').forEach(t =>
    t.classList.toggle('active', t.dataset.type === type)
  );
  document.getElementById('form-url').classList.toggle('active', type === 'url');
  document.getElementById('form-email').classList.toggle('active', type === 'email');
}

/* ---------- Examples ---------- */
function fillExample(type, value) {
  if (type === 'url') document.getElementById('url-input').value = value;
}

function fillEmailExample(kind) {
  if (kind === 'safe') {
    document.getElementById('email-sender').value = 'alice@company.com';
    document.getElementById('email-subject').value = 'Quarterly report attached';
    document.getElementById('email-body').value =
      'Hi team,\n\nPlease find the Q4 quarterly report attached. Let me know if you have any questions about the revenue numbers.\n\nBest,\nAlice';
  } else {
    document.getElementById('email-sender').value = 'security@n0t-a-bank.com';
    document.getElementById('email-subject').value = 'URGENT: Your Account Has Been Suspended!';
    document.getElementById('email-body').value =
      'Dear Valued Customer,\n\nWe detected unauthorized activity on your account. Your account has been SUSPENDED.\n\nYou must verify your identity immediately or your account will be permanently closed within 24 hours!\n\nClick here to verify: https://secure-banking-verify.tk/login?user=confirm\n\nEnter your password, social security number and credit card details to restore access.\n\nFailing to act will result in legal action.\n\n- Bank Security Team';
  }
}

/* ---------- Scanning ---------- */
async function scanURL() {
  const url = document.getElementById('url-input').value.trim();
  if (!url) { toast('Please enter a URL', true); return; }
  await doScan('/api/scan/url', { url }, 'btn-scan-url');
}

async function scanEmail() {
  const body = document.getElementById('email-body').value.trim();
  if (!body) { toast('Please enter email body text', true); return; }
  const sender = document.getElementById('email-sender').value.trim();
  const subject = document.getElementById('email-subject').value.trim();
  await doScan('/api/scan/email', { body, sender, subject }, 'btn-scan-email');
}

async function doScan(endpoint, payload, btnId) {
  const btn = document.getElementById(btnId);
  btn.classList.add('loading');
  showState('scanning');

  try {
    const res = await fetch(endpoint, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(payload),
    });
    const data = await res.json();
    if (data.error) throw new Error(data.error);

    addToHistory(data, payload);
    renderResult(data);
    showState('result');
    updateSidebarStats();
  } catch (e) {
    toast('Scan failed: ' + e.message, true);
    showState('empty');
  }

  btn.classList.remove('loading');
}

function showState(name) {
  ['empty', 'scanning', 'result'].forEach(s => {
    const el = document.getElementById(s + '-state');
    if (el) el.style.display = s === name ? '' : 'none';
  });
}

/* ---------- Render result ---------- */
function renderResult(data) {
  const score = data.threat_score;
  const risk = data.risk_level;
  const color = riskColor(risk);
  const circumference = 2 * Math.PI * 52; // r=52

  // Gauge
  const dashArray = (score / 100) * circumference;
  ['gauge-fill', 'gauge-glow'].forEach(id => {
    const el = document.getElementById(id);
    el.style.strokeDasharray = `${dashArray} ${circumference}`;
    el.style.stroke = color;
  });

  animateNumber('gauge-score', 0, Math.round(score), 1000);

  // Badge
  const badge = document.getElementById('risk-badge');
  badge.textContent = risk.toUpperCase();
  badge.className = 'risk-badge ' + risk;

  // Meta
  document.getElementById('result-type').textContent =
    data.input_type === 'url' ? 'URL Analysis' : 'Email Analysis';
  const target = data.details.url || data.details.subject || 'Email scan';
  const targetEl = document.getElementById('result-target');
  targetEl.textContent = target;
  targetEl.title = target;

  // Analysis method indicator
  const methodEl = document.getElementById('analysis-method');
  const ai = data.details.ai_analysis;
  if (ai && ai.available) {
    methodEl.className = 'analysis-method ai-enhanced';
    methodEl.innerHTML = '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M12 2a4 4 0 0 0-4 4v2H6a2 2 0 0 0-2 2v10a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V10a2 2 0 0 0-2-2h-2V6a4 4 0 0 0-4-4Z"/></svg> ML + Gemini AI';
  } else {
    methodEl.className = 'analysis-method ml-only';
    methodEl.innerHTML = '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M18 20V10"/><path d="M12 20V4"/><path d="M6 20v-6"/></svg> ML Only';
  }

  // Verdict
  const verdict = document.getElementById('result-verdict');
  const verdictText = document.getElementById('verdict-text');
  if (data.is_phishing) {
    verdict.className = 'result-verdict threat';
    verdict.querySelector('.verdict-icon').innerHTML =
      '<circle cx="12" cy="12" r="10"/><path d="m15 9-6 6"/><path d="m9 9 6 6"/>';
    verdictText.textContent = `Phishing detected — Threat score ${score}/100`;
  } else {
    verdict.className = 'result-verdict safe';
    verdict.querySelector('.verdict-icon').innerHTML =
      '<path d="M22 11.08V12a10 10 0 1 1-5.93-9.14"/><polyline points="22 4 12 14.01 9 11.01"/>';
    verdictText.textContent = `No phishing detected — Threat score ${score}/100`;
  }

  // Signals
  const signals = data.details.top_signals || [];
  const sigSection = document.getElementById('signals-section');
  const sigList = document.getElementById('signals-list');
  if (signals.length) {
    sigSection.style.display = '';
    sigList.innerHTML = signals.map(s =>
      `<div class="signal-item${score >= 80 ? ' critical' : ''}">
        <span class="signal-dot"></span>${escapeHtml(s)}
      </div>`
    ).join('');
  } else {
    sigSection.style.display = 'none';
  }

  // AI analysis
  renderAIAnalysis(data.details.ai_analysis);

  // Features chart
  renderFeatureChart(data.details.features || {}, data.input_type);
}

function renderFeatureChart(features, type) {
  const chart = document.getElementById('features-chart');
  const important = type === 'url'
    ? ['url_length', 'domain_length', 'entropy', 'num_dots', 'num_hyphens',
       'has_ip_address', 'has_https', 'suspicious_tld', 'brand_in_subdomain',
       'is_shortened', 'subdomain_depth', 'digit_ratio']
    : ['urgency_score', 'credential_score', 'reward_score', 'threat_score',
       'impersonation_score', 'manipulation_score', 'subject_urgency_score',
       'subject_caps_ratio', 'has_suspicious_link_tld', 'num_links',
       'caps_ratio', 'link_to_text_ratio', 'sender_name_mismatch_proxy',
       'num_exclamation_marks', 'has_unsubscribe'];

  const vals = important.map(k => ({ name: k, value: features[k] ?? 0 }));
  const maxVal = Math.max(...vals.map(v => Math.abs(v.value)), 1);

  chart.innerHTML = vals.map(v => {
    const pct = Math.min(Math.abs(v.value) / maxVal * 100, 100);
    const color = featureColor(v.name, v.value);
    const display = v.name.replace(/_/g, ' ');
    return `
      <div class="feature-bar">
        <span class="feature-name" title="${display}">${display}</span>
        <div class="feature-track">
          <div class="feature-fill" style="width:${pct}%;background:${color}"></div>
        </div>
        <span class="feature-val">${formatNum(v.value)}</span>
      </div>`;
  }).join('');
}

function featureColor(name, value) {
  const bad = ['has_ip_address', 'suspicious_tld', 'brand_in_subdomain', 'brand_in_path',
    'is_shortened', 'has_at_symbol', 'has_double_slash_redirect', 'urgency_score',
    'credential_score', 'reward_score', 'threat_score', 'impersonation_score',
    'manipulation_score', 'subject_urgency_score', 'subject_caps_ratio',
    'has_suspicious_link_tld', 'caps_ratio', 'num_exclamation_marks',
    'link_to_text_ratio', 'sender_name_mismatch_proxy'];
  const good = ['has_https', 'has_unsubscribe'];

  if (good.includes(name)) return value > 0 ? '#22c55e' : '#64748b';
  if (bad.includes(name)) return value > 0 ? '#ef4444' : '#64748b';
  return '#38bdf8';
}

/* ---------- AI Analysis ---------- */
function renderAIAnalysis(ai) {
  const section = document.getElementById('ai-section');
  if (!ai || !ai.available) {
    section.style.display = 'none';
    return;
  }
  section.style.display = '';

  document.getElementById('ai-confidence').textContent =
    `${Math.round(ai.confidence * 100)}% confidence`;

  document.getElementById('ai-reasoning').textContent = ai.reasoning || '';

  const tacticsEl = document.getElementById('ai-tactics');
  if (ai.tactics && ai.tactics.length) {
    tacticsEl.innerHTML =
      '<div class="sub-label">Tactics Identified</div>' +
      ai.tactics.map(t => `<div class="ai-tactic-item">${escapeHtml(t)}</div>`).join('');
  } else {
    tacticsEl.innerHTML = '';
  }

  const recsEl = document.getElementById('ai-recommendations');
  if (ai.recommendations && ai.recommendations.length) {
    recsEl.innerHTML =
      '<div class="sub-label">Recommendations</div>' +
      ai.recommendations.map(r => `<div class="ai-rec-item">${escapeHtml(r)}</div>`).join('');
  } else {
    recsEl.innerHTML = '';
  }
}

/* ---------- History ---------- */
function addToHistory(data, payload) {
  state.history.unshift({
    data,
    payload,
    time: new Date(),
  });
  if (state.history.length > 50) state.history.pop();
}

function renderHistory() {
  const list = document.getElementById('history-list');
  if (!state.history.length) {
    list.innerHTML = '<div class="empty-state small"><p>No scans yet. Go to the Scanner to analyse URLs or emails.</p></div>';
    return;
  }
  list.innerHTML = state.history.map((h, i) => {
    const d = h.data;
    const target = d.details.url || d.details.subject || 'Email scan';
    const time = h.time.toLocaleTimeString();
    return `
      <div class="history-item" onclick="replayHistory(${i})">
        <div class="history-score ${d.risk_level}">${Math.round(d.threat_score)}</div>
        <div class="history-info">
          <div class="history-target">${escapeHtml(target)}</div>
          <div class="history-meta">${d.input_type.toUpperCase()} &middot; ${d.details.ai_analysis?.available ? 'ML + AI' : 'ML'} &middot; ${time}</div>
        </div>
        <span class="history-badge ${d.risk_level}">${d.risk_level}</span>
      </div>`;
  }).join('');
}

function replayHistory(idx) {
  const h = state.history[idx];
  if (!h) return;
  switchView('scanner');
  renderResult(h.data);
  showState('result');
}

function clearHistory() {
  state.history = [];
  renderHistory();
  updateSidebarStats();
  refreshStats();
  toast('History cleared');
}

/* ---------- Stats ---------- */
function updateSidebarStats() {
  const total = state.history.length;
  const threats = state.history.filter(h => h.data.is_phishing).length;
  document.getElementById('stat-total').textContent = total;
  document.getElementById('stat-threats').textContent = threats;
  document.getElementById('stat-safe').textContent = total - threats;
}

function refreshStats() {
  const h = state.history;
  const safe = h.filter(x => x.data.threat_score < 40).length;
  const suspicious = h.filter(x => x.data.threat_score >= 40 && x.data.threat_score < 70).length;
  const phishing = h.filter(x => x.data.threat_score >= 70).length;
  const avg = h.length ? (h.reduce((s, x) => s + x.data.threat_score, 0) / h.length).toFixed(1) : '—';

  document.getElementById('stats-safe').textContent = safe;
  document.getElementById('stats-suspicious').textContent = suspicious;
  document.getElementById('stats-phishing').textContent = phishing;
  document.getElementById('stats-avg-score').textContent = avg;

  // Distribution
  const buckets = [0, 0, 0, 0, 0];
  h.forEach(x => {
    const s = x.data.threat_score;
    if (s <= 20) buckets[0]++;
    else if (s <= 40) buckets[1]++;
    else if (s <= 60) buckets[2]++;
    else if (s <= 80) buckets[3]++;
    else buckets[4]++;
  });
  const maxBucket = Math.max(...buckets, 1);
  for (let i = 0; i < 5; i++) {
    document.getElementById('dist-' + i).style.height = (buckets[i] / maxBucket * 100) + '%';
  }

  // Recent threats
  const threats = h.filter(x => x.data.is_phishing).slice(0, 5);
  const list = document.getElementById('recent-threats-list');
  if (!threats.length) {
    list.innerHTML = '<p class="muted">No threats detected yet</p>';
  } else {
    list.innerHTML = threats.map(t => {
      const target = t.data.details.url || t.data.details.subject || 'Email';
      return `
        <div class="history-item" style="padding:.6rem .75rem">
          <div class="history-score ${t.data.risk_level}" style="width:36px;height:36px;font-size:.75rem">
            ${Math.round(t.data.threat_score)}
          </div>
          <div class="history-info">
            <div class="history-target" style="font-size:.82rem">${escapeHtml(target)}</div>
          </div>
        </div>`;
    }).join('');
  }
}

/* ---------- Utilities ---------- */
function animateNumber(elId, from, to, duration) {
  const el = document.getElementById(elId);
  const start = performance.now();
  function step(now) {
    const t = Math.min((now - start) / duration, 1);
    const ease = 1 - Math.pow(1 - t, 3);
    el.textContent = Math.round(from + (to - from) * ease);
    if (t < 1) requestAnimationFrame(step);
  }
  requestAnimationFrame(step);
}

function riskColor(level) {
  const colors = { safe: '#22c55e', low: '#22c55e', medium: '#eab308', high: '#f97316', critical: '#ef4444' };
  return colors[level] || '#38bdf8';
}

function formatNum(n) {
  if (Number.isInteger(n)) return n.toString();
  return Number(n).toFixed(2);
}

function escapeHtml(s) {
  const div = document.createElement('div');
  div.textContent = s;
  return div.innerHTML;
}

function toast(msg, isError = false) {
  const container = document.getElementById('toast-container');
  const el = document.createElement('div');
  el.className = 'toast' + (isError ? ' error' : '');
  el.textContent = msg;
  container.appendChild(el);
  setTimeout(() => el.remove(), 3000);
}

/* ---------- Keyboard shortcut ---------- */
document.addEventListener('keydown', e => {
  if (e.key === 'Enter' && !e.shiftKey) {
    const active = document.activeElement;
    if (active?.id === 'url-input') { e.preventDefault(); scanURL(); }
  }
});

/* ---------- Health check ---------- */
(async function checkAPI() {
  try {
    const res = await fetch('/api/health');
    const data = await res.json();
    if (data.status !== 'ok') throw new Error();

    const geminiEl = document.getElementById('gemini-status');
    if (geminiEl && data.gemini_available) {
      geminiEl.innerHTML = '<span class="pulse-dot" style="background:var(--accent)"></span> Gemini Online';
      geminiEl.style.color = 'var(--accent)';
    }
  } catch {
    const badge = document.querySelector('.api-badge');
    if (badge) {
      badge.innerHTML = '<span class="pulse-dot" style="background:var(--red)"></span> API Offline';
      badge.style.color = 'var(--red)';
    }
  }
})();
