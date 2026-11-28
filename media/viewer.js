/* global acquireVsCodeApi */
(function () {
  'use strict';
  const vscode = acquireVsCodeApi();
  const app = document.getElementById('app');

  let state = {
    name: '',
    summary: null,
    pageSize: 100,
    page: 0,
    total: 0,
    rows: [],
    selected: null,
    tab: 'items',
    req: 0,
  };

  function esc(s) {
    return String(s == null ? '' : s)
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;');
  }

  function post(msg) {
    state.req += 1;
    vscode.postMessage({ ...msg, req: state.req });
  }

  function fmtSize(n) {
    if (n >= 1048576) return `${(n / 1048576).toFixed(1)} MB`;
    if (n >= 1024) return `${(n / 1024).toFixed(1)} KB`;
    return `${n} B`;
  }

  function renderShell() {
    const s = state.summary;
    const m = s.meta || {};
    const errChip = s.findingErrors > 0 ? `<span class="chip bad"><b>Errors:</b> ${s.findingErrors}</span>` : '<span class="chip"><b>Errors:</b> 0</span>';
    const warnChip = s.findingWarnings > 0 ? `<span class="chip warn"><b>Warnings:</b> ${s.findingWarnings}</span>` : '';

    app.innerHTML = `
      <div class="top">
        <div class="title">
          <span class="name">${esc(state.name)}</span>
          <span class="kind">${esc(m.format)} · ${esc(m.duration || '')} · ${fmtSize(s.fileSize)} · 100% offline</span>
        </div>
        <div class="summary">
          <span class="chip"><b>Targets / Phases:</b> ${s.hotspotCount}</span>
          <span class="chip"><b>Build Meta:</b> ${s.runtimeCount}</span>
          ${errChip}${warnChip}
        </div>
        <div class="toolbar">
          <input id="q" type="search" placeholder="Filter by target, header, template, flag or rule..." />
          <select id="kindFilter">
            <option value="">All entries</option>
            <option value="hotspot">Targets &amp; Phases</option>
            <option value="runtime">Build Metadata</option>
            <option value="findings">With Findings</option>
          </select>
          <button id="filterBtn" type="button">Filter</button>
          <span class="sep"></span>
          <div id="protools"></div>
        </div>
        <div class="tabs">
          <button class="tab on" data-tab="items" type="button">All (${s.rowCount})</button>
          <button class="tab" data-tab="hotspots" type="button">Hot Targets (${s.hotspotCount})</button>
          <button class="tab" data-tab="runtime" type="button">Build Meta (${s.runtimeCount})</button>
          <button class="tab" data-tab="findings" type="button">Findings (${(s.findings || []).length})</button>
        </div>
        <div id="hint" class="hint"></div>
      </div>
      <div class="main">
        <div id="leftPane" class="tablewrap"></div>
        <div id="detail" class="detail"><p class="muted">Select a compiler phase, translation unit or Ninja target to inspect timing and findings.</p></div>
      </div>
      <div class="pager">
        <button id="prev" type="button">Prev</button>
        <span id="pageInfo"></span>
        <button id="next" type="button">Next</button>
      </div>
    `;

    const q = document.getElementById('q');
    const kSel = document.getElementById('kindFilter');
    const runFilter = () => {
      state.page = 0;
      post({ type: 'filter', filter: { text: q.value, kind: kSel.value } });
    };
    document.getElementById('filterBtn').addEventListener('click', runFilter);
    q.addEventListener('keydown', (e) => { if (e.key === 'Enter') runFilter(); });
    kSel.addEventListener('change', runFilter);

    document.querySelectorAll('.tab').forEach((btn) => {
      btn.addEventListener('click', () => {
        document.querySelectorAll('.tab').forEach((b) => b.classList.remove('on'));
        btn.classList.add('on');
        state.tab = btn.dataset.tab;
        renderPane();
      });
    });

    document.getElementById('prev').addEventListener('click', () => {
      if (state.page > 0) { state.page -= 1; loadPage(); }
    });
    document.getElementById('next').addEventListener('click', () => {
      if ((state.page + 1) * state.pageSize < state.total) { state.page += 1; loadPage(); }
    });
  }

  function loadPage() {
    post({ type: 'page', from: state.page * state.pageSize, n: state.pageSize });
  }

  function riskClass(risk) {
    if (risk === 'error') return 'bad';
    if (risk === 'warning') return 'warn-text';
    return 'ok';
  }

  function renderPane() {
    const pane = document.getElementById('leftPane');
    const s = state.summary;
    if (!pane || !s) return;

    if (state.tab === 'hotspots') {
      const list = s.hotspots || [];
      pane.innerHTML = list.length
        ? `<table><thead><tr><th>Target / Phase</th><th>Scope</th><th>Duration / Opt</th><th>Share / Std</th><th>Status</th></tr></thead><tbody>${
          list.map((h) => `<tr data-idx="${h.index}"><td>${esc(h.name)}</td><td>${esc(h.scope)}</td><td>${esc(h.selfSize)}</td><td>${esc(h.sharePct)}</td><td class="${riskClass(h.risk)}">${esc(h.risk)}</td></tr>`).join('')
        }</tbody></table>`
        : '<p class="muted">No target or phase rows.</p>';
      bindRowClicks(pane);
      return;
    }

    if (state.tab === 'runtime') {
      const list = s.runtime || [];
      pane.innerHTML = list.length
        ? `<table><thead><tr><th>Badge</th><th>Metric</th><th>Scope</th><th>Value</th></tr></thead><tbody>${
          list.map((r) => `<tr data-idx="${r.index}"><td><span class="badge">${esc(r.badge)}</span></td><td>${esc(r.name)}</td><td>${esc(r.scope)}</td><td>${esc(r.value)}</td></tr>`).join('')
        }</tbody></table>`
        : '<p class="muted">No build metadata rows.</p>';
      bindRowClicks(pane);
      return;
    }

    if (state.tab === 'findings') {
      const list = s.findings || [];
      pane.innerHTML = list.length
        ? `<table><thead><tr><th>Severity</th><th>Rule</th><th>Scope</th><th>Message</th></tr></thead><tbody>${
          list.map((f) => `<tr><td class="${riskClass(f.severity)}">${esc(f.severity.toUpperCase())}</td><td><code>${esc(f.rule)}</code></td><td>${esc(f.scope)}</td><td>${esc(f.message)}</td></tr>`).join('')
        }</tbody></table>`
        : '<p class="muted">No findings flagged.</p>';
      return;
    }

    pane.innerHTML = state.rows.length
      ? `<table><thead><tr><th>Badge</th><th>Name</th><th>Scope</th><th>Duration / Value</th><th>Status</th></tr></thead><tbody>${
        state.rows.map((r) => `<tr data-idx="${r.index}" class="${state.selected === r.index ? 'sel' : ''}"><td><span class="badge">${esc(r.badge)}</span></td><td>${esc(r.name)}</td><td>${esc(r.scope)}</td><td>${esc(r.value)}</td><td class="${riskClass(r.risk)}">${esc(r.security)}</td></tr>`).join('')
      }</tbody></table>`
      : '<p class="muted">No matching entries.</p>';
    bindRowClicks(pane);
    renderPager();
  }

  function bindRowClicks(pane) {
    pane.querySelectorAll('tr[data-idx]').forEach((tr) => {
      tr.addEventListener('click', () => {
        const idx = Number(tr.dataset.idx);
        state.selected = idx;
        pane.querySelectorAll('tr.sel').forEach((x) => x.classList.remove('sel'));
        tr.classList.add('sel');
        post({ type: 'detail', index: idx });
      });
    });
  }

  function renderPager() {
    const info = document.getElementById('pageInfo');
    const prev = document.getElementById('prev');
    const next = document.getElementById('next');
    if (!info) return;
    const pages = Math.max(1, Math.ceil(state.total / state.pageSize));
    info.textContent = `Page ${state.page + 1} of ${pages} (${state.total} rows)`;
    prev.disabled = state.page <= 0;
    next.disabled = (state.page + 1) * state.pageSize >= state.total;
  }

  function renderDetail(d) {
    const box = document.getElementById('detail');
    if (!box) return;
    if (!d) {
      box.innerHTML = '<p class="muted">No entry selected.</p>';
      return;
    }
    const attrs = Object.entries(d.attrs || {}).map(([k, v]) => `<tr><th>${esc(k)}</th><td>${esc(v)}</td></tr>`).join('');
    const flist = (d.findings || []).length
      ? `<h4>Findings</h4><ul>${d.findings.map((f) => `<li class="${riskClass(f.severity)}"><b>[${esc(f.severity.toUpperCase())}] ${esc(f.rule)}</b>: ${esc(f.message)}</li>`).join('')}</ul>`
      : '';
    box.innerHTML = `
      <h3>${esc(d.name)} <span class="badge">${esc(d.badge)}</span></h3>
      <p class="muted">${esc(d.scope)} · ref #${esc(d.line)}</p>
      <table class="kv"><tbody>${attrs}</tbody></table>
      ${flist}
      <h4>Raw Entry</h4>
      <pre>${esc(d.raw)}</pre>
    `;
  }

  window.addEventListener('message', (ev) => {
    const m = ev.data;
    if (!m || typeof m !== 'object') return;
    if (m.type === 'init') {
      if (m.error) {
        app.innerHTML = `<div class="error"><h3>Could not open ${esc(m.name)}</h3><p>${esc(m.error)}</p></div>`;
        return;
      }
      state.name = m.name;
      state.summary = m.summary;
      state.pageSize = m.pageSize || 100;
      state.total = m.total || 0;
      state.rows = m.rows || [];
      renderShell();
      renderPane();
      if (state.rows.length) {
        state.selected = state.rows[0].index;
        post({ type: 'detail', index: state.rows[0].index });
      }
    } else if (m.type === 'page') {
      state.total = m.total || 0;
      state.rows = m.rows || [];
      renderPane();
    } else if (m.type === 'detail') {
      renderDetail(m.detail);
    } else if (m.type === 'hint') {
      const h = document.getElementById('hint');
      if (h) h.textContent = m.text || '';
    }
  });

  post({ type: 'ready' });
})();
