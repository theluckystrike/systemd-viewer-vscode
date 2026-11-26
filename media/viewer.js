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
    tab: 'directives',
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
    const scoreChip = s.hardeningScore == null
      ? ''
      : `<span class="chip ${s.hardeningScore < 50 ? 'bad' : (s.hardeningScore < 80 ? 'warn' : '')}"><b>Hardening:</b> ${s.hardeningScore}/100</span>`;
    const warnChip = s.warningCount > 0 ? `<span class="chip warn"><b>Warnings:</b> ${s.warningCount}</span>` : '';
    const secOpts = (s.sectionNames || []).map((sec) => `<option value="${esc(sec)}">[${esc(sec)}]</option>`).join('');

    app.innerHTML = `
      <div class="top">
        <div class="title">
          <span class="name">${esc(state.name)}</span>
          <span class="kind">.${esc(s.unitType)} · ${fmtSize(s.fileSize)} · 100% offline</span>
        </div>
        <div class="summary">
          <span class="chip"><b>Sections:</b> ${s.sectionCount}</span>
          <span class="chip"><b>Directives:</b> ${s.directiveCount}</span>
          <span class="chip"><b>Dependencies:</b> ${s.dependencyCount}</span>
          ${scoreChip}
          ${warnChip}
        </div>
        <div class="toolbar">
          <input id="q" type="search" placeholder="Filter by section, directive or value..." />
          <select id="sectionFilter">
            <option value="">All sections</option>
            ${secOpts}
          </select>
          <button id="filterBtn" type="button">Filter</button>
          <span class="sep"></span>
          <div id="protools"></div>
        </div>
        <div class="tabs">
          <button class="tab on" data-tab="directives" type="button">Directives (${s.directiveCount})</button>
          <button class="tab" data-tab="deps" type="button">Dependencies (${s.dependencyCount})</button>
          <button class="tab" data-tab="hardening" type="button">Hardening (${s.hardening ? s.hardening.length : 0})</button>
          <button class="tab" data-tab="schedules" type="button">Timer Schedules (${s.scheduleCount})</button>
        </div>
        <div id="hint" class="hint"></div>
      </div>
      <div class="main">
        <div id="leftPane" class="tablewrap"></div>
        <div id="detail" class="detail"><p class="muted">Select a directive to inspect its section, value and unit hardening checklist.</p></div>
      </div>
      <div class="pager">
        <button id="prev" type="button">Prev</button>
        <span id="pageInfo"></span>
        <button id="next" type="button">Next</button>
      </div>
    `;

    const q = document.getElementById('q');
    const secSel = document.getElementById('sectionFilter');
    const runFilter = () => {
      state.page = 0;
      post({ type: 'filter', filter: { text: q.value, section: secSel.value } });
    };
    document.getElementById('filterBtn').addEventListener('click', runFilter);
    q.addEventListener('keydown', (e) => { if (e.key === 'Enter') runFilter(); });
    secSel.addEventListener('change', runFilter);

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

  function renderPane() {
    const left = document.getElementById('leftPane');
    const pager = document.querySelector('.pager');
    const s = state.summary;

    if (state.tab === 'deps') {
      pager.style.display = 'none';
      const rows = (s.dependencies || []).map((d) => `<tr>
        <td><code>[${esc(d.section)}]</code></td>
        <td><strong>${esc(d.relation)}</strong></td>
        <td><code>${esc(d.target)}</code></td>
        <td class="num">L${d.line}</td>
      </tr>`).join('');
      left.innerHTML = `<table id="grid">
        <thead><tr><th>Section</th><th>Relation</th><th>Target Unit</th><th class="num">Line</th></tr></thead>
        <tbody>${rows || '<tr><td colspan="4" class="muted">No unit dependencies declared.</td></tr>'}</tbody>
      </table>`;
      return;
    }

    if (state.tab === 'hardening') {
      pager.style.display = 'none';
      const rows = (s.hardening || []).map((h) => `<tr>
        <td><code>${esc(h.directive)}</code></td>
        <td class="${h.pass ? 'ok' : (h.severity === 'error' ? 'bad' : '')}"><strong>${h.pass ? 'PASS' : esc(h.severity.toUpperCase())}</strong></td>
        <td><code>${esc(h.value)}</code></td>
        <td class="num">${h.weight}</td>
        <td>${esc(h.note)}</td>
      </tr>`).join('');
      left.innerHTML = rows
        ? `<table id="grid"><thead><tr><th>Directive</th><th>Result</th><th>Current Value</th><th class="num">Weight</th><th>Guidance</th></tr></thead><tbody>${rows}</tbody></table>`
        : '<p class="muted" style="padding:12px;">Hardening scorecard applies to [Service] units.</p>';
      return;
    }

    if (state.tab === 'schedules') {
      pager.style.display = 'none';
      const rows = (s.schedules || []).map((sc) => `<tr>
        <td><code>${esc(sc.expression)}</code></td>
        <td>${esc(sc.description)}</td>
        <td><code>${esc((sc.nextRuns || []).slice(0, 3).join(', ') || 'Monotonic / custom')}</code></td>
      </tr>`).join('');
      left.innerHTML = `<table id="grid">
        <thead><tr><th>Trigger</th><th>Decoded Schedule</th><th>Upcoming UTC Runs</th></tr></thead>
        <tbody>${rows || '<tr><td colspan="3" class="muted">No [Timer] schedules in this unit.</td></tr>'}</tbody>
      </table>`;
      return;
    }

    pager.style.display = 'flex';
    const body = state.rows.map((r) => {
      const sel = state.selected === r.index ? ' class="sel"' : '';
      const depBadge = r.isDependency ? '<span class="badge-muted">DEP</span>' : '';
      const errBadge = r.status === 'error' ? '<span class="badge-mismatch">ROOT</span>' : '';
      return `<tr data-idx="${r.index}"${sel}>
        <td class="num">L${r.line}</td>
        <td><code>[${esc(r.section)}]</code></td>
        <td><strong>${esc(r.key)}</strong>${depBadge}${errBadge}</td>
        <td><code>${esc(r.value)}</code></td>
      </tr>`;
    }).join('');
    left.innerHTML = `<table id="grid">
      <thead><tr><th class="num">Line</th><th>Section</th><th>Directive</th><th>Value</th></tr></thead>
      <tbody>${body || '<tr><td colspan="4" class="muted">No matching directives.</td></tr>'}</tbody>
    </table>`;

    left.querySelectorAll('tbody tr[data-idx]').forEach((tr) => {
      tr.addEventListener('click', () => {
        const idx = Number(tr.dataset.idx);
        state.selected = idx;
        left.querySelectorAll('tbody tr').forEach((row) => row.classList.toggle('sel', Number(row.dataset.idx) === idx));
        post({ type: 'detail', index: idx });
      });
    });

    const pages = Math.max(1, Math.ceil(state.total / state.pageSize));
    document.getElementById('pageInfo').textContent = `Page ${state.page + 1} of ${pages} (${state.total} directives)`;
    document.getElementById('prev').disabled = state.page <= 0;
    document.getElementById('next').disabled = (state.page + 1) * state.pageSize >= state.total;
  }

  function renderDetail(d) {
    const el = document.getElementById('detail');
    if (!d) {
      el.innerHTML = '<p class="muted">No directive selected.</p>';
      return;
    }
    const pairs = [
      ['Section', `[${d.section}]`],
      ['Directive', d.key],
      ['Value', d.value],
      ['Line', `L${d.line}`],
      ['Dependency', d.isDependency ? 'Yes' : 'No'],
      ['Hardening Score', d.hardeningScore == null ? 'N/A' : `${d.hardeningScore}/100`],
    ];
    const rows = pairs.map(([k, v]) => `<tr><td><strong>${esc(k)}</strong></td><td><code>${esc(v)}</code></td></tr>`).join('');
    const hRows = (d.hardening || []).map((h) => `<tr>
      <td><code>${esc(h.directive)}</code></td>
      <td class="${h.pass ? 'ok' : (h.severity === 'error' ? 'bad' : '')}">${h.pass ? 'PASS' : esc(h.severity.toUpperCase())}</td>
      <td><code>${esc(h.value)}</code></td>
    </tr>`).join('');
    el.innerHTML = `
      <div class="dhead"><strong>${esc(d.key)}</strong><span class="muted">L${d.line}</span></div>
      <table class="splits"><thead><tr><th>Field</th><th>Value</th></tr></thead><tbody>${rows}</tbody></table>
      ${hRows ? `<div class="attr-head"><strong>Hardening Scorecard (${d.hardeningScore}/100)</strong></div><table class="splits"><thead><tr><th>Check</th><th>Status</th><th>Value</th></tr></thead><tbody>${hRows}</tbody></table>` : ''}
    `;
  }

  window.addEventListener('message', (ev) => {
    const m = ev.data;
    if (!m || typeof m !== 'object') return;
    switch (m.type) {
      case 'init':
        if (m.error) {
          app.innerHTML = `<div class="error"><strong>Could not open ${esc(m.name)}</strong><p>${esc(m.error)}</p></div>`;
          return;
        }
        state.name = m.name;
        state.summary = m.summary;
        state.pageSize = m.pageSize || 100;
        state.page = 0;
        renderShell();
        loadPage();
        return;
      case 'pageResult':
        state.total = m.total;
        state.rows = m.rows || [];
        renderPane();
        if (state.rows.length && state.selected == null) {
          state.selected = state.rows[0].index;
          post({ type: 'detail', index: state.selected });
        }
        return;
      case 'filterResult':
        state.total = m.count;
        document.getElementById('hint').textContent = m.count < m.total ? `Showing ${m.count} of ${m.total} directives.` : '';
        loadPage();
        return;
      case 'detailResult':
        renderDetail(m.detail);
        return;
      case 'zovoAlso': {
        const anchor = m.anchor && document.getElementById(m.anchor);
        if (anchor && m.html) {
          const old = document.querySelector('.zovo-also');
          if (old) old.remove();
          anchor.insertAdjacentHTML('afterend', m.html);
        }
        return;
      }
      case 'hint':
        if (document.getElementById('hint')) document.getElementById('hint').textContent = m.text || '';
        return;
      default:
    }
  });

  post({ type: 'ready' });
})();
