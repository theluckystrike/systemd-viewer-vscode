'use strict';
// Offline systemd unit parser (.service, .timer, .socket, .mount, .target), dependency graph,
// OnCalendar schedule preview, security hardening scorecard and Pro report builders.

const DEP_DIRECTIVES = new Set([
  'Requires', 'Requisite', 'Wants', 'BindsTo', 'PartOf', 'Upholds',
  'Conflicts', 'Before', 'After', 'OnFailure', 'OnSuccess',
  'WantedBy', 'RequiredBy', 'UpheldBy', 'Also',
]);

const HARDENING_CHECKS = [
  {
    key: 'User',
    weight: 20,
    check: (map) => {
      const vals = map.get('User') || [];
      const last = vals[vals.length - 1] || '';
      const dyn = (map.get('DynamicUser') || []).slice(-1)[0] || '';
      if (/^(yes|true|1)$/i.test(dyn)) return { pass: true, value: 'DynamicUser=yes', note: 'Runs under an ephemeral non-root user.' };
      if (!last) return { pass: false, severity: 'error', value: '(unset -> root)', note: 'No User= set; service runs as root by default.' };
      if (/^(root|0)$/i.test(last)) return { pass: false, severity: 'error', value: `User=${last}`, note: 'Service explicitly runs as root.' };
      return { pass: true, value: `User=${last}`, note: 'Runs as dedicated non-root user.' };
    },
  },
  {
    key: 'NoNewPrivileges',
    weight: 15,
    check: (map) => {
      const v = (map.get('NoNewPrivileges') || []).slice(-1)[0] || '';
      if (/^(yes|true|1)$/i.test(v)) return { pass: true, value: v, note: 'Prevents privilege escalation via setuid/setgid.' };
      return { pass: false, severity: 'error', value: v || '(unset)', note: 'Set NoNewPrivileges=yes to block privilege escalation.' };
    },
  },
  {
    key: 'ProtectSystem',
    weight: 15,
    check: (map) => {
      const v = (map.get('ProtectSystem') || []).slice(-1)[0] || '';
      if (/^(strict|full)$/i.test(v)) return { pass: true, value: v, note: 'Mounts OS filesystem hierarchy read-only.' };
      if (/^(yes|true|1)$/i.test(v)) return { pass: true, value: v, note: 'Protects /usr and /boot (consider ProtectSystem=strict).' };
      return { pass: false, severity: 'warning', value: v || '(unset)', note: 'Set ProtectSystem=strict (or full) to mount system paths read-only.' };
    },
  },
  {
    key: 'PrivateTmp',
    weight: 10,
    check: (map) => {
      const v = (map.get('PrivateTmp') || []).slice(-1)[0] || '';
      if (/^(yes|true|1)$/i.test(v)) return { pass: true, value: v, note: 'Uses isolated /tmp and /var/tmp namespace.' };
      return { pass: false, severity: 'warning', value: v || '(unset)', note: 'Set PrivateTmp=yes to isolate temporary files.' };
    },
  },
  {
    key: 'ProtectHome',
    weight: 10,
    check: (map) => {
      const v = (map.get('ProtectHome') || []).slice(-1)[0] || '';
      if (/^(yes|true|read-only|tmpfs|1)$/i.test(v)) return { pass: true, value: v, note: 'Restricts access to /home, /root and /run/user.' };
      return { pass: false, severity: 'warning', value: v || '(unset)', note: 'Set ProtectHome=yes (or read-only) if home directories are not needed.' };
    },
  },
  {
    key: 'PrivateDevices',
    weight: 10,
    check: (map) => {
      const v = (map.get('PrivateDevices') || []).slice(-1)[0] || '';
      if (/^(yes|true|1)$/i.test(v)) return { pass: true, value: v, note: 'Denies direct access to physical /dev devices.' };
      return { pass: false, severity: 'warning', value: v || '(unset)', note: 'Set PrivateDevices=yes unless hardware device access is required.' };
    },
  },
  {
    key: 'ProtectKernelTunables',
    weight: 7,
    check: (map) => {
      const v = (map.get('ProtectKernelTunables') || []).slice(-1)[0] || '';
      if (/^(yes|true|1)$/i.test(v)) return { pass: true, value: v, note: 'Protects /proc/sys and /sys kernel tunables.' };
      return { pass: false, severity: 'warning', value: v || '(unset)', note: 'Set ProtectKernelTunables=yes to make kernel variables read-only.' };
    },
  },
  {
    key: 'RestrictSUIDSGID',
    weight: 7,
    check: (map) => {
      const v = (map.get('RestrictSUIDSGID') || []).slice(-1)[0] || '';
      if (/^(yes|true|1)$/i.test(v)) return { pass: true, value: v, note: 'Prevents creating SUID/SGID files.' };
      return { pass: false, severity: 'warning', value: v || '(unset)', note: 'Set RestrictSUIDSGID=yes to block SUID/SGID bit creation.' };
    },
  },
  {
    key: 'MemoryDenyWriteExecute',
    weight: 6,
    check: (map) => {
      const v = (map.get('MemoryDenyWriteExecute') || []).slice(-1)[0] || '';
      if (/^(yes|true|1)$/i.test(v)) return { pass: true, value: v, note: 'Blocks writable+executable memory mappings.' };
      return { pass: false, severity: 'warning', value: v || '(unset)', note: 'Set MemoryDenyWriteExecute=yes when JIT is not needed.' };
    },
  },
];

function unitTypeOf(fileName) {
  const m = String(fileName || '').match(/\.(service|timer|socket|mount|target|path|slice|scope)$/i);
  return m ? m[1].toLowerCase() : 'unit';
}

function decodeOnCalendar(expr, nowDate = new Date()) {
  const raw = String(expr || '').trim();
  if (!raw) return { expression: '', description: 'Empty OnCalendar expression', nextRuns: [] };
  const lower = raw.toLowerCase();
  const base = new Date(nowDate.getTime());
  base.setUTCSeconds(0, 0);

  const fmt = (d) => d.toISOString().replace('.000Z', 'Z');
  const nextRuns = [];

  if (lower === 'minutely') {
    for (let i = 1; i <= 10; i += 1) nextRuns.push(fmt(new Date(base.getTime() + i * 60000)));
    return { expression: raw, description: 'Every minute at :00 seconds (UTC)', nextRuns };
  }
  if (lower === 'hourly') {
    const t = new Date(base.getTime());
    t.setUTCMinutes(0, 0, 0);
    for (let i = 1; i <= 10; i += 1) nextRuns.push(fmt(new Date(t.getTime() + i * 3600000)));
    return { expression: raw, description: 'Every hour at :00 (UTC)', nextRuns };
  }
  if (lower === 'daily') {
    const t = new Date(Date.UTC(base.getUTCFullYear(), base.getUTCMonth(), base.getUTCDate(), 0, 0, 0));
    for (let i = 1; i <= 10; i += 1) nextRuns.push(fmt(new Date(t.getTime() + i * 86400000)));
    return { expression: raw, description: 'Every day at 00:00:00 UTC', nextRuns };
  }
  if (lower === 'weekly') {
    const t = new Date(Date.UTC(base.getUTCFullYear(), base.getUTCMonth(), base.getUTCDate(), 0, 0, 0));
    const daysToMon = (8 - t.getUTCDay()) % 7 || 7;
    const first = t.getTime() + daysToMon * 86400000;
    for (let i = 0; i < 10; i += 1) nextRuns.push(fmt(new Date(first + i * 7 * 86400000)));
    return { expression: raw, description: 'Every Monday at 00:00:00 UTC', nextRuns };
  }
  if (lower === 'monthly') {
    for (let i = 1; i <= 10; i += 1) {
      nextRuns.push(fmt(new Date(Date.UTC(base.getUTCFullYear(), base.getUTCMonth() + i, 1, 0, 0, 0))));
    }
    return { expression: raw, description: 'First day of every month at 00:00:00 UTC', nextRuns };
  }
  if (lower === 'yearly' || lower === 'annually') {
    for (let i = 1; i <= 5; i += 1) {
      nextRuns.push(fmt(new Date(Date.UTC(base.getUTCFullYear() + i, 0, 1, 0, 0, 0))));
    }
    return { expression: raw, description: 'Every year on Jan 1 at 00:00:00 UTC', nextRuns };
  }

  // Handle *:0/N or *-*-* *:0/N minute step
  const stepMin = raw.match(/(?:\*-\*-\*\s+)?\*:0?\/(\d+)(?::00)?$/);
  if (stepMin) {
    const step = Math.max(1, Math.min(60, Number(stepMin[1])));
    let cur = base.getTime() + 60000;
    while (nextRuns.length < 10) {
      const d = new Date(cur);
      if (d.getUTCMinutes() % step === 0) nextRuns.push(fmt(d));
      cur += 60000;
    }
    return { expression: raw, description: `Every ${step} minutes (UTC)`, nextRuns };
  }

  // Handle [Mon..Fri ]*-*-* HH:MM[:SS]
  const dailyTime = raw.match(/^(?:(Mon\.\.Fri|Sat,Sun)\s+)?\*-\*-\*\s+(\d{1,2}):(\d{2})(?::(\d{2}))?$/i);
  if (dailyTime) {
    const dowSpec = dailyTime[1] ? dailyTime[1].toLowerCase() : '';
    const hh = Number(dailyTime[2]);
    const mm = Number(dailyTime[3]);
    const ss = Number(dailyTime[4] || 0);
    let cur = new Date(Date.UTC(base.getUTCFullYear(), base.getUTCMonth(), base.getUTCDate(), hh, mm, ss));
    if (cur.getTime() <= nowDate.getTime()) cur = new Date(cur.getTime() + 86400000);
    let guard = 0;
    while (nextRuns.length < 10 && guard < 120) {
      guard += 1;
      const dow = cur.getUTCDay();
      const ok = !dowSpec || (dowSpec === 'mon..fri' ? (dow >= 1 && dow <= 5) : (dow === 0 || dow === 6));
      if (ok) nextRuns.push(fmt(cur));
      cur = new Date(cur.getTime() + 86400000);
    }
    const dayLabel = dowSpec === 'mon..fri' ? 'Weekdays' : (dowSpec === 'sat,sun' ? 'Weekends' : 'Every day');
    const pad = (n) => String(n).padStart(2, '0');
    return { expression: raw, description: `${dayLabel} at ${pad(hh)}:${pad(mm)}:${pad(ss)} UTC`, nextRuns };
  }

  return { expression: raw, description: `Custom systemd calendar spec (${raw})`, nextRuns };
}

function parseSystemdUnit(buf, fileName = 'unit.service', nowDate = new Date()) {
  const text = Buffer.isBuffer(buf) ? buf.toString('utf8') : String(buf || '');
  const rawLines = text.split(/\r?\n/);
  const unitType = unitTypeOf(fileName);

  const directives = [];
  const sections = new Map();
  const sectionOrder = [];
  let curSection = '';

  for (let i = 0; i < rawLines.length; i += 1) {
    let line = rawLines[i].trim();
    const startLine = i + 1;
    if (!line || line.startsWith('#') || line.startsWith(';')) continue;

    while (line.endsWith('\\') && i + 1 < rawLines.length) {
      line = `${line.slice(0, -1).trim()} ${rawLines[i + 1].trim()}`.trim();
      i += 1;
    }

    const secMatch = line.match(/^\[([^\]]+)\]$/);
    if (secMatch) {
      curSection = secMatch[1].trim();
      if (!sections.has(curSection)) {
        sections.set(curSection, new Map());
        sectionOrder.push(curSection);
      }
      continue;
    }

    const eq = line.indexOf('=');
    if (eq === -1) continue;
    const key = line.slice(0, eq).trim();
    const value = line.slice(eq + 1).trim();
    const secName = curSection || '(root)';
    if (!sections.has(secName)) {
      sections.set(secName, new Map());
      sectionOrder.push(secName);
    }
    const secMap = sections.get(secName);
    if (!secMap.has(key)) secMap.set(key, []);
    secMap.get(key).push(value);

    const isDep = DEP_DIRECTIVES.has(key);
    directives.push({
      index: directives.length + 1,
      section: secName,
      key,
      value,
      line: startLine,
      isDependency: isDep,
      status: 'ok',
      notes: [],
    });
  }

  if (!directives.length) {
    throw new Error(`No systemd sections or key=value directives found in ${fileName}.`);
  }

  // Dependencies
  const dependencies = [];
  for (const d of directives) {
    if (!d.isDependency || !d.value) continue;
    const targets = d.value.split(/\s+/).filter(Boolean);
    for (const target of targets) {
      dependencies.push({
        section: d.section,
        relation: d.key,
        target,
        line: d.line,
      });
    }
  }

  // Timer schedules
  const timerMap = sections.get('Timer') || new Map();
  const schedules = [];
  for (const cal of (timerMap.get('OnCalendar') || [])) {
    if (cal) schedules.push(decodeOnCalendar(cal, nowDate));
  }
  for (const k of ['OnBootSec', 'OnStartupSec', 'OnUnitActiveSec', 'OnUnitInactiveSec']) {
    for (const val of (timerMap.get(k) || [])) {
      if (val) schedules.push({ expression: `${k}=${val}`, description: `Monotonic timer trigger (${k}: ${val})`, nextRuns: [] });
    }
  }

  // Hardening scorecard (for .service or units containing [Service])
  const serviceMap = sections.get('Service') || null;
  const hardening = [];
  const findings = [];
  let hardeningScore = null;

  if (serviceMap || unitType === 'service') {
    const sMap = serviceMap || new Map();
    let earned = 0;
    let totalWeight = 0;
    for (const hc of HARDENING_CHECKS) {
      totalWeight += hc.weight;
      const res = hc.check(sMap);
      if (res.pass) earned += hc.weight;
      hardening.push({
        directive: hc.key,
        weight: hc.weight,
        pass: res.pass,
        severity: res.pass ? 'ok' : (res.severity || 'warning'),
        value: res.value,
        note: res.note,
      });
      if (!res.pass) {
        findings.push({
          severity: res.severity || 'warning',
          category: 'Hardening',
          directive: hc.key,
          line: 0,
          finding: res.note,
        });
      }
    }
    hardeningScore = totalWeight ? Math.round((earned / totalWeight) * 100) : 100;

    // Mark User=root directive row as error
    for (const d of directives) {
      if (d.section === 'Service' && d.key === 'User' && /^(root|0)$/i.test(d.value)) {
        d.status = 'error';
        d.notes.push('Runs as root user.');
      }
    }
  }

  // General unit findings
  const unitMap = sections.get('Unit') || new Map();
  if (!(unitMap.get('Description') || []).some(Boolean)) {
    findings.push({ severity: 'warning', category: 'Metadata', directive: 'Description', line: 0, finding: 'Missing Description= in [Unit] section.' });
  }
  if (serviceMap && !(serviceMap.get('Restart') || []).some(Boolean)) {
    findings.push({ severity: 'warning', category: 'Reliability', directive: 'Restart', line: 0, finding: 'No Restart= policy configured in [Service].' });
  }

  const description = (unitMap.get('Description') || [])[0] || '';
  const errorCount = findings.filter((f) => f.severity === 'error').length;
  const warningCount = findings.filter((f) => f.severity === 'warning').length;

  return {
    fileName,
    unitType,
    description,
    sectionNames: sectionOrder,
    directives,
    dependencies,
    schedules,
    hardening,
    hardeningScore,
    findings,
    stats: {
      sectionCount: sectionOrder.length,
      directiveCount: directives.length,
      dependencyCount: dependencies.length,
      scheduleCount: schedules.length,
      hardeningScore,
      errorCount,
      warningCount,
    },
  };
}

function buildHardeningAuditMarkdown(entries) {
  const lines = [
    '# Systemd Security Hardening Audit',
    '',
    `Scanned **${entries.length}** systemd unit file${entries.length === 1 ? '' : 's'} offline.`,
    '',
    '| Unit File | Type | Sections | Directives | Dependencies | Hardening Score | Errors | Warnings |',
    '| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: |',
  ];
  for (const e of entries) {
    const s = e.parsed.stats;
    const scoreStr = s.hardeningScore == null ? 'N/A' : `${s.hardeningScore}/100`;
    lines.push(`| ${e.fileName} | .${e.parsed.unitType} | ${s.sectionCount} | ${s.directiveCount} | ${s.dependencyCount} | ${scoreStr} | ${s.errorCount} | ${s.warningCount} |`);
  }
  for (const e of entries) {
    lines.push('', `## ${e.fileName}`, '');
    if (e.parsed.hardening.length) {
      lines.push('| Directive | Status | Value | Recommendation |', '| --- | --- | --- | --- |');
      for (const h of e.parsed.hardening) {
        lines.push(`| \`${h.directive}\` | ${h.pass ? 'PASS' : h.severity.toUpperCase()} | \`${h.value}\` | ${h.note} |`);
      }
    } else if (e.parsed.findings.length) {
      lines.push('| Severity | Category | Directive | Finding |', '| --- | --- | --- | --- |');
      for (const f of e.parsed.findings) {
        lines.push(`| ${f.severity.toUpperCase()} | ${f.category} | \`${f.directive}\` | ${f.finding} |`);
      }
    } else {
      lines.push('No hardening or reliability findings.');
    }
  }
  lines.push('');
  return lines.join('\n');
}

function buildUnitDiffMarkdown(leftName, leftParsed, rightName, rightParsed) {
  const toMap = (p) => {
    const m = new Map();
    for (const d of p.directives) {
      const k = `[${d.section}] ${d.key}`;
      if (!m.has(k)) m.set(k, []);
      m.get(k).push(d.value);
    }
    return m;
  };
  const lm = toMap(leftParsed);
  const rm = toMap(rightParsed);
  const added = [];
  const removed = [];
  const changed = [];

  for (const [k, rv] of rm.entries()) {
    if (!lm.has(k)) added.push({ key: k, val: rv.join(' ; ') });
    else if (lm.get(k).join(' ; ') !== rv.join(' ; ')) {
      changed.push({ key: k, left: lm.get(k).join(' ; '), right: rv.join(' ; ') });
    }
  }
  for (const [k, lv] of lm.entries()) {
    if (!rm.has(k)) removed.push({ key: k, val: lv.join(' ; ') });
  }

  const ls = leftParsed.stats.hardeningScore == null ? 'N/A' : `${leftParsed.stats.hardeningScore}/100`;
  const rs = rightParsed.stats.hardeningScore == null ? 'N/A' : `${rightParsed.stats.hardeningScore}/100`;
  const lines = [
    '# Systemd Unit Comparison',
    '',
    `- **Baseline:** \`${leftName}\` (${leftParsed.stats.directiveCount} directives, hardening ${ls})`,
    `- **Target:** \`${rightName}\` (${rightParsed.stats.directiveCount} directives, hardening ${rs})`,
    `- **Summary:** +${added.length} added, -${removed.length} removed, ~${changed.length} changed`,
    '',
    '## Added Directives',
    '',
  ];
  if (!added.length) lines.push('None.', '');
  else {
    lines.push('| Directive | Value |', '| --- | --- |');
    for (const a of added) lines.push(`| \`${a.key}\` | \`${a.val}\` |`);
    lines.push('');
  }
  lines.push('## Removed Directives', '');
  if (!removed.length) lines.push('None.', '');
  else {
    lines.push('| Directive | Value |', '| --- | --- |');
    for (const r of removed) lines.push(`| \`${r.key}\` | \`${r.val}\` |`);
    lines.push('');
  }
  lines.push('## Changed Directives', '');
  if (!changed.length) lines.push('None.', '');
  else {
    lines.push('| Directive | Baseline | Target |', '| --- | --- | --- |');
    for (const c of changed) lines.push(`| \`${c.key}\` | \`${c.left}\` | \`${c.right}\` |`);
    lines.push('');
  }
  return lines.join('\n');
}

function csvCell(v) {
  const s = String(v == null ? '' : v);
  return /[",\r\n]/.test(s) ? `"${s.replace(/"/g, '""')}"` : s;
}

function buildUnitCsv(parsed) {
  const header = ['Index', 'Section', 'Directive', 'Value', 'Line', 'IsDependency', 'Status'];
  const rows = [header.map(csvCell).join(',')];
  for (const d of parsed.directives) {
    rows.push([d.index, d.section, d.key, d.value, d.line, d.isDependency ? 'yes' : 'no', d.status].map(csvCell).join(','));
  }
  return `${rows.join('\n')}\n`;
}

function buildUnitDocsMarkdown(parsed, fileName) {
  const s = parsed.stats;
  const lines = [
    `# Systemd Unit Documentation: ${fileName}`,
    '',
    `- **Type:** \`.${parsed.unitType}\``,
    `- **Description:** ${parsed.description || '(none)'}`,
    `- **Sections:** ${parsed.sectionNames.join(', ')}`,
    `- **Hardening Score:** ${s.hardeningScore == null ? 'N/A' : `${s.hardeningScore}/100`}`,
    '',
    '## Dependency Table',
    '',
  ];
  if (!parsed.dependencies.length) {
    lines.push('No unit dependencies declared.', '');
  } else {
    lines.push('| Section | Relation | Target Unit | Line |', '| --- | --- | --- | ---: |');
    for (const dep of parsed.dependencies) {
      lines.push(`| [${dep.section}] | \`${dep.relation}\` | \`${dep.target}\` | ${dep.line} |`);
    }
    lines.push('');
  }
  lines.push('## Directives', '', '| Line | Section | Key | Value |', '| ---: | --- | --- | --- |');
  for (const d of parsed.directives) {
    lines.push(`| ${d.line} | [${d.section}] | \`${d.key}\` | \`${d.value}\` |`);
  }
  lines.push('');
  return lines.join('\n');
}

module.exports = {
  unitTypeOf,
  decodeOnCalendar,
  parseSystemdUnit,
  buildHardeningAuditMarkdown,
  buildUnitDiffMarkdown,
  buildUnitCsv,
  buildUnitDocsMarkdown,
};
