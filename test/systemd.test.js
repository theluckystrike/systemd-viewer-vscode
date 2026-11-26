'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('fs');
const path = require('path');
const {
  unitTypeOf,
  decodeOnCalendar,
  parseSystemdUnit,
  buildHardeningAuditMarkdown,
  buildUnitDiffMarkdown,
  buildUnitCsv,
  buildUnitDocsMarkdown,
} = require('../src/systemd');
const { SystemdViewModel } = require('../src/view');
const { editorHtml, csp } = require('../src/html');

const FIXED_NOW = new Date('2026-11-26T12:00:00Z');

test('detects systemd unit types from filename', () => {
  assert.equal(unitTypeOf('api.service'), 'service');
  assert.equal(unitTypeOf('backup.timer'), 'timer');
  assert.equal(unitTypeOf('app.socket'), 'socket');
  assert.equal(unitTypeOf('data.mount'), 'mount');
  assert.equal(unitTypeOf('multi-user.target'), 'target');
});

test('decodes OnCalendar expressions into descriptions and upcoming UTC runs', () => {
  const daily = decodeOnCalendar('daily', FIXED_NOW);
  assert.match(daily.description, /00:00:00 UTC/);
  assert.equal(daily.nextRuns.length, 10);
  assert.equal(daily.nextRuns[0], '2026-11-27T00:00:00Z');

  const step = decodeOnCalendar('*:0/15', FIXED_NOW);
  assert.match(step.description, /Every 15 minutes/);
  assert.equal(step.nextRuns[0], '2026-11-26T12:15:00Z');

  const weekdays = decodeOnCalendar('Mon..Fri *-*-* 09:30:00', FIXED_NOW);
  assert.match(weekdays.description, /Weekdays at 09:30:00 UTC/);
  assert.equal(weekdays.nextRuns.length, 10);
});

test('parses sample api-worker.service with dependencies and hardening scorecard', () => {
  const buf = fs.readFileSync(path.join(__dirname, '..', 'samples', 'api-worker.service'));
  const parsed = parseSystemdUnit(buf, 'api-worker.service', FIXED_NOW);
  assert.equal(parsed.unitType, 'service');
  assert.deepEqual(parsed.sectionNames, ['Unit', 'Service', 'Install']);
  assert.ok(parsed.stats.dependencyCount >= 6);
  assert.equal(parsed.stats.hardeningScore, 60);
  assert.equal(parsed.stats.errorCount, 0);
});

test('flags User=root and missing NoNewPrivileges as errors', () => {
  const unit = [
    '[Unit]',
    'Description=Insecure Service',
    '[Service]',
    'User=root',
    'ExecStart=/usr/local/bin/daemon',
  ].join('\n');
  const parsed = parseSystemdUnit(unit, 'insecure.service', FIXED_NOW);
  assert.equal(parsed.stats.hardeningScore, 0);
  assert.equal(parsed.stats.errorCount, 2);
  assert.ok(parsed.findings.some((f) => f.directive === 'User' && f.severity === 'error'));
});

test('parses .timer unit with OnCalendar and OnUnitActiveSec schedules', () => {
  const timer = [
    '[Unit]',
    'Description=Nightly DB Backup Timer',
    '[Timer]',
    'OnCalendar=*-*-* 02:30:00',
    'OnUnitActiveSec=12h',
    'Persistent=true',
    '[Install]',
    'WantedBy=timers.target',
  ].join('\n');
  const parsed = parseSystemdUnit(timer, 'db-backup.timer', FIXED_NOW);
  assert.equal(parsed.unitType, 'timer');
  assert.equal(parsed.stats.scheduleCount, 2);
  assert.equal(parsed.stats.hardeningScore, null);
  assert.equal(parsed.schedules[0].nextRuns[0], '2026-11-27T02:30:00Z');
});

test('SystemdViewModel filters by section and text', () => {
  const buf = fs.readFileSync(path.join(__dirname, '..', 'samples', 'api-worker.service'));
  const parsed = parseSystemdUnit(buf, 'api-worker.service', FIXED_NOW);
  const vm = new SystemdViewModel(parsed, 'api-worker.service', buf.length);
  assert.ok(vm.totalCount() >= 15);
  assert.equal(vm.setFilter({ text: '', section: 'Install' }), 1);
  assert.equal(vm.setFilter({ text: 'ProtectSystem', section: '' }), 1);
  const det = vm.detail(1);
  assert.equal(det.section, 'Unit');
});

test('Pro report builders produce hardening audit, unit diff, CSV and Markdown docs', () => {
  const buf = fs.readFileSync(path.join(__dirname, '..', 'samples', 'api-worker.service'));
  const left = parseSystemdUnit(buf, 'api-worker.service', FIXED_NOW);
  const rightText = buf.toString('utf8').replace('PrivateTmp=yes', 'PrivateTmp=yes\nProtectHome=yes\nPrivateDevices=yes');
  const right = parseSystemdUnit(rightText, 'api-worker-hardened.service', FIXED_NOW);

  const audit = buildHardeningAuditMarkdown([{ fileName: 'api-worker.service', parsed: left }]);
  assert.match(audit, /Systemd Security Hardening Audit/);
  assert.match(audit, /60\/100/);

  const diff = buildUnitDiffMarkdown('api-worker.service', left, 'api-worker-hardened.service', right);
  assert.match(diff, /ProtectHome/);
  assert.match(diff, /80\/100/);

  const csv = buildUnitCsv(left);
  assert.match(csv, /^Index,Section,Directive,Value,Line,IsDependency,Status/);
  const docs = buildUnitDocsMarkdown(left, 'api-worker.service');
  assert.match(docs, /Dependency Table/);
});

test('editorHtml emits strict CSP with nonce', () => {
  const html = editorHtml({ cspSource: 'vscode-resource:', script: 'v.js', styleUri: 'v.css', title: 'api.service', nonce: 'xyz789' });
  assert.match(html, /default-src 'none'/);
  assert.match(html, /nonce-xyz789/);
  assert.match(csp('vscode-resource:', 'n2'), /script-src 'nonce-n2'/);
});
