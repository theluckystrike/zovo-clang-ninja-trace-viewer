'use strict';
module.exports = {
  prefix: 'zovoClangNinja',
  triesKey: 'zovoClangNinja.proTrial',
  slot: '#protools',
  tools: [
    { id: 'auditClangNinja', title: 'Audit Clang or Ninja trace', command: 'zovoClangNinja.auditClangNinja' },
    { id: 'diffClangNinja', title: 'Compare two build traces', command: 'zovoClangNinja.diffClangNinja' },
    { id: 'exportClangNinjaInventory', title: 'Export build trace inventory', command: 'zovoClangNinja.exportClangNinjaInventory' },
  ],
};
