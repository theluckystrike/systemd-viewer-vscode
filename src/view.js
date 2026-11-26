'use strict';
// View model for Systemd Unit & Service Viewer: pagination, section/text filter, dependencies, schedules and hardening.

class SystemdViewModel {
  constructor(parsed, name, fileSize) {
    this.parsed = parsed;
    this.name = name;
    this.fileSize = fileSize;
    this.filter = { text: '', section: '' };
    this.filtered = parsed.directives.slice();
  }

  summary() {
    const s = this.parsed.stats;
    return {
      name: this.name,
      unitType: this.parsed.unitType,
      description: this.parsed.description,
      fileSize: this.fileSize,
      sectionNames: this.parsed.sectionNames,
      sectionCount: s.sectionCount,
      directiveCount: s.directiveCount,
      dependencyCount: s.dependencyCount,
      scheduleCount: s.scheduleCount,
      hardeningScore: s.hardeningScore,
      errorCount: s.errorCount,
      warningCount: s.warningCount,
      dependencies: this.parsed.dependencies.slice(0, 300),
      schedules: this.parsed.schedules.slice(0, 100),
      hardening: this.parsed.hardening,
      findings: this.parsed.findings.slice(0, 300),
    };
  }

  totalCount() {
    return this.parsed.directives.length;
  }

  count() {
    return this.filtered.length;
  }

  setFilter(f) {
    const text = f && typeof f.text === 'string' ? f.text.trim().toLowerCase() : '';
    const section = f && typeof f.section === 'string' ? f.section.trim() : '';
    this.filter = { text, section };
    this.filtered = this.parsed.directives.filter((d) => {
      if (section && d.section !== section) return false;
      if (text) {
        const hay = `${d.section} ${d.key} ${d.value}`.toLowerCase();
        if (!hay.includes(text)) return false;
      }
      return true;
    });
    return this.filtered.length;
  }

  rows(from, limit) {
    const start = Math.max(0, Number(from) || 0);
    const n = Math.max(1, Math.min(500, Number(limit) || 100));
    return this.filtered.slice(start, start + n).map((d) => ({
      index: d.index,
      section: d.section,
      key: d.key,
      value: d.value,
      line: d.line,
      isDependency: d.isDependency,
      status: d.status,
    }));
  }

  detail(index) {
    const d = this.parsed.directives.find((x) => x.index === index) || this.parsed.directives[0] || null;
    if (!d) return null;
    return {
      index: d.index,
      section: d.section,
      key: d.key,
      value: d.value,
      line: d.line,
      isDependency: d.isDependency,
      status: d.status,
      notes: d.notes,
      hardeningScore: this.parsed.hardeningScore,
      hardening: this.parsed.hardening,
    };
  }
}

module.exports = { SystemdViewModel };
