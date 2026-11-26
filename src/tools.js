'use strict';
// Pro tools for Systemd Unit & Service Viewer:
//   1. auditHardening: Offline Markdown security hardening audit across one unit file or a folder.
//   2. diffUnits: Two-unit systemd diff in Markdown.
//   3. exportUnitDocs: Non-destructive Markdown + CSV service documentation & dependency table export.
const vscode = require('vscode');
const fs = require('fs');
const path = require('path');
const {
  parseSystemdUnit,
  buildHardeningAuditMarkdown,
  buildUnitDiffMarkdown,
  buildUnitCsv,
  buildUnitDocsMarkdown,
} = require('./systemd');

const UNIT_FILE_RE = /\.(service|timer|socket|mount|target)$/i;
const UNIT_FILTERS = { 'Systemd Unit Files': ['service', 'timer', 'socket', 'mount', 'target', 'conf'] };

function uniquePath(targetPath) {
  if (!fs.existsSync(targetPath)) return targetPath;
  const dir = path.dirname(targetPath);
  const ext = path.extname(targetPath);
  const base = path.basename(targetPath, ext);
  for (let i = 1; i < 10000; i += 1) {
    const cand = path.join(dir, `${base}-${i}${ext}`);
    if (!fs.existsSync(cand)) return cand;
  }
  return path.join(dir, `${base}-${Date.now()}${ext}`);
}

async function resolveTargetUri(uri, provider, openLabel = 'Select systemd unit file') {
  if (uri && uri.scheme) return uri;
  if (provider && provider.active && provider.active.uri) return provider.active.uri;
  const ed = vscode.window.activeTextEditor;
  if (ed && ed.document && UNIT_FILE_RE.test(path.basename(ed.document.uri.fsPath || ed.document.uri.path))) {
    return ed.document.uri;
  }
  const picked = await vscode.window.showOpenDialog({
    canSelectMany: false,
    filters: UNIT_FILTERS,
    openLabel,
  });
  return picked && picked[0] ? picked[0] : null;
}

function listUnitFilesInDir(dirPath, maxDepth = 4) {
  const out = [];
  function walk(dir, depth) {
    if (depth > maxDepth) return;
    let entries;
    try { entries = fs.readdirSync(dir, { withFileTypes: true }); } catch (e) { return; }
    for (const e of entries) {
      if (e.name === 'node_modules' || e.name === '.git') continue;
      const full = path.join(dir, e.name);
      if (e.isFile() && UNIT_FILE_RE.test(e.name)) out.push(full);
      else if (e.isDirectory() && depth < maxDepth) walk(full, depth + 1);
    }
  }
  walk(dirPath, 0);
  return out.sort();
}

function createTools({ provider, pro, reach }) {
  async function auditHardening(uri, opts = {}) {
    if (!(await pro.allowed('auditHardening', opts))) return undefined;
    const target = await resolveTargetUri(uri, provider);
    if (!target) return undefined;

    const targetPath = target.fsPath;
    const isDir = target.scheme === 'file' && fs.existsSync(targetPath) && fs.statSync(targetPath).isDirectory();
    const files = isDir ? listUnitFilesInDir(targetPath) : [targetPath];
    if (!files.length) {
      vscode.window.showInformationMessage('No systemd unit files were found in this folder.');
      return undefined;
    }

    const entries = [];
    for (const f of files) {
      const buf = f === targetPath && target.scheme !== 'file'
        ? Buffer.from(await vscode.workspace.fs.readFile(target))
        : fs.readFileSync(f);
      entries.push({ fileName: path.basename(f), parsed: parseSystemdUnit(buf, path.basename(f)) });
    }
    const md = buildHardeningAuditMarkdown(entries);
    const doc = await vscode.workspace.openTextDocument({ content: md, language: 'markdown' });
    await vscode.window.showTextDocument(doc, { preview: false });
    await pro.produced('auditHardening');
    if (reach) reach.refresh();
    return { files: files.length, markdown: md };
  }

  async function diffUnits(uri, opts = {}) {
    if (!(await pro.allowed('diffUnits', opts))) return undefined;
    const left = await resolveTargetUri(uri, provider, 'Select baseline systemd unit file');
    if (!left) return undefined;

    let right = opts.compareUri || null;
    if (!right) {
      const picked = await vscode.window.showOpenDialog({
        canSelectMany: false,
        filters: UNIT_FILTERS,
        openLabel: 'Select second systemd unit file to compare',
      });
      right = picked && picked[0] ? picked[0] : null;
    }
    if (!right) return undefined;

    const leftBuf = Buffer.from(await vscode.workspace.fs.readFile(left));
    const rightBuf = Buffer.from(await vscode.workspace.fs.readFile(right));
    const leftName = path.basename(left.fsPath || left.path);
    const rightName = path.basename(right.fsPath || right.path);
    const md = buildUnitDiffMarkdown(
      leftName,
      parseSystemdUnit(leftBuf, leftName),
      rightName,
      parseSystemdUnit(rightBuf, rightName),
    );
    const doc = await vscode.workspace.openTextDocument({ content: md, language: 'markdown' });
    await vscode.window.showTextDocument(doc, { preview: false });
    await pro.produced('diffUnits');
    if (reach) reach.refresh();
    return { markdown: md };
  }

  async function exportUnitDocs(uri, opts = {}) {
    if (!(await pro.allowed('exportUnitDocs', opts))) return undefined;
    const target = await resolveTargetUri(uri, provider);
    if (!target) return undefined;

    const targetPath = target.fsPath;
    const bytes = await vscode.workspace.fs.readFile(target);
    const baseName = path.basename(targetPath);
    const parsed = parseSystemdUnit(Buffer.from(bytes), baseName);
    const stemRaw = baseName.replace(/\.(service|timer|socket|mount|target)$/i, '') || 'unit';
    const defaultOut = uniquePath(path.join(path.dirname(targetPath), `${stemRaw}.unit.md`));
    const saveUri = opts.outPath
      ? vscode.Uri.file(uniquePath(opts.outPath))
      : await vscode.window.showSaveDialog({
        defaultUri: vscode.Uri.file(defaultOut),
        filters: { 'Markdown Unit Docs': ['md'] },
        saveLabel: 'Save systemd unit documentation',
      });
    if (!saveUri) return undefined;

    const mdPath = uniquePath(saveUri.fsPath);
    const dir = path.dirname(mdPath);
    const stem = path.basename(mdPath, '.md').replace(/\.unit$/i, '');
    const csvPath = uniquePath(path.join(dir, `${stem}.unit.csv`));

    fs.writeFileSync(mdPath, buildUnitDocsMarkdown(parsed, baseName), 'utf8');
    fs.writeFileSync(csvPath, buildUnitCsv(parsed), 'utf8');

    const doc = await vscode.workspace.openTextDocument(vscode.Uri.file(mdPath));
    await vscode.window.showTextDocument(doc, { preview: false });
    await pro.produced('exportUnitDocs');
    if (reach) reach.refresh();
    return { files: [mdPath, csvPath], directives: parsed.stats.directiveCount };
  }

  return { auditHardening, diffUnits, exportUnitDocs };
}

module.exports = { createTools, uniquePath, listUnitFilesInDir };
