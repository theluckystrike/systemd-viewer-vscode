'use strict';
module.exports = {
  prefix: 'zovoSystemd',
  triesKey: 'zovoSystemd.proTrial',
  slot: '#protools',
  tools: [
    { id: 'auditHardening', title: 'Audit systemd security hardening', command: 'zovoSystemd.auditHardening' },
    { id: 'diffUnits', title: 'Compare two systemd unit files', command: 'zovoSystemd.diffUnits' },
    { id: 'exportUnitDocs', title: 'Export unit docs and dependency table', command: 'zovoSystemd.exportUnitDocs' },
  ],
};
