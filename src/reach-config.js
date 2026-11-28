'use strict';
module.exports = {
  prefix: 'zovoTomcatServlet',
  triesKey: 'zovoTomcatServlet.proTrial',
  slot: '#protools',
  tools: [
    { id: 'auditTomcatServlet', title: 'Audit Tomcat & servlet config', command: 'zovoTomcatServlet.auditTomcatServlet' },
    { id: 'diffTomcatServlet', title: 'Compare two servlet configs', command: 'zovoTomcatServlet.diffTomcatServlet' },
    { id: 'exportTomcatInventory', title: 'Export servlet config report', command: 'zovoTomcatServlet.exportTomcatInventory' },
  ],
};
