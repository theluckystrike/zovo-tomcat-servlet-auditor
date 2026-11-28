'use strict';
const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('fs');
const path = require('path');
const {
  parseTomcatServletConfig,
  buildAuditMarkdown,
  buildDiffMarkdown,
  buildInventoryMarkdown,
  buildInventoryCsv,
} = require('../src/tomcatservlet');
const { TomcatServletViewModel } = require('../src/view');
const { editorHtml, csp } = require('../src/html');

const sampleServer = fs.readFileSync(path.join(__dirname, '..', 'samples', 'server.xml'), 'utf8');
const sampleWeb = fs.readFileSync(path.join(__dirname, '..', 'samples', 'web.xml'), 'utf8');
const sampleUsers = fs.readFileSync(path.join(__dirname, '..', 'samples', 'tomcat-users.xml'), 'utf8');

describe('Tomcat & Servlet Auditor parser and security checks', () => {
  it('parses sample server.xml and flags default shutdown, Ghostcat AJP, weak TLS, HTTP no-redirect, xpoweredBy, autoDeploy and ErrorReportValve', () => {
    const parsed = parseTomcatServletConfig(sampleServer, 'server.xml');
    assert.equal(parsed.meta.format, 'Tomcat server.xml');
    const rules = new Set(parsed.findings.map((f) => f.rule));
    assert.ok(rules.has('tomcat-default-shutdown-command'));
    assert.ok(rules.has('tomcat-ajp-ghostcat-risk'));
    assert.ok(rules.has('tomcat-ajp-exposed-address'));
    assert.ok(rules.has('tomcat-weak-tls-protocol'));
    assert.ok(rules.has('tomcat-http-no-redirect'));
    assert.ok(rules.has('tomcat-xpoweredby-exposed'));
    assert.ok(rules.has('tomcat-autodeploy-enabled'));
    assert.ok(rules.has('tomcat-error-valve-info-leak'));
  });

  it('parses sample web.xml and flags directory listings, wildcard CORS, debug and insecure session cookies', () => {
    const parsed = parseTomcatServletConfig(sampleWeb, 'web.xml');
    assert.equal(parsed.meta.format, 'Servlet web.xml');
    const rules = new Set(parsed.findings.map((f) => f.rule));
    assert.ok(rules.has('servlet-directory-listings-enabled'));
    assert.ok(rules.has('servlet-cors-wildcard'));
    assert.ok(rules.has('servlet-debug-enabled'));
    assert.ok(rules.has('servlet-cookie-missing-httponly'));
    assert.ok(rules.has('servlet-cookie-missing-secure'));
  });

  it('parses sample tomcat-users.xml and flags plaintext password and manager roles', () => {
    const parsed = parseTomcatServletConfig(sampleUsers, 'tomcat-users.xml');
    assert.equal(parsed.meta.format, 'Tomcat Users XML');
    const rules = new Set(parsed.findings.map((f) => f.rule));
    assert.ok(rules.has('tomcat-user-plaintext-password'));
    assert.ok(rules.has('tomcat-manager-role-enabled'));
  });

  it('parses context.xml, jetty.xml and catalina.properties', () => {
    const ctx = '<Context privileged="true" useHttpOnly="false"><Resource name="jdbc/AppDB" type="javax.sql.DataSource" password="dbSecretPassword1" /></Context>';
    const p1 = parseTomcatServletConfig(ctx, 'context.xml');
    assert.equal(p1.meta.format, 'Tomcat context.xml');
    const r1 = new Set(p1.findings.map((f) => f.rule));
    assert.ok(r1.has('tomcat-context-privileged'));
    assert.ok(r1.has('tomcat-cookie-httponly-disabled'));
    assert.ok(r1.has('tomcat-jndi-plaintext-password'));

    const jetty = '<Configure><Set name="sendServerVersion">true</Set><Set name="sendStackTrace">true</Set><Set name="keyStorePassword">storePass99</Set></Configure>';
    const p2 = parseTomcatServletConfig(jetty, 'jetty.xml');
    assert.equal(p2.meta.format, 'Jetty Server XML');
    const r2 = new Set(p2.findings.map((f) => f.rule));
    assert.ok(r2.has('jetty-send-server-version'));
    assert.ok(r2.has('jetty-send-stacktrace'));
    assert.ok(r2.has('jetty-plaintext-keystore-password'));

    const cat = 'tomcat.util.http.parser.HttpParser.requestTargetAllow=|\nkeystore.password=mySecretPass\n';
    const p3 = parseTomcatServletConfig(cat, 'catalina.properties');
    assert.equal(p3.meta.format, 'Catalina Properties');
    const r3 = new Set(p3.findings.map((f) => f.rule));
    assert.ok(r3.has('catalina-relaxed-request-target'));
    assert.ok(r3.has('catalina-plaintext-password'));
  });

  it('reports zero findings on hardened server.xml', () => {
    const clean = [
      '<Server port="-1" shutdown="DISABLED">',
      '  <Connector port="8443" protocol="org.apache.coyote.http11.Http11NioProtocol" SSLEnabled="true" sslEnabledProtocols="TLSv1.2,TLSv1.3" xpoweredBy="false" />',
      '  <Host name="localhost" autoDeploy="false">',
      '    <Valve className="org.apache.catalina.valves.ErrorReportValve" showReport="false" showServerInfo="false" />',
      '  </Host>',
      '</Server>',
    ].join('\n');
    const parsed = parseTomcatServletConfig(clean, 'server.xml');
    assert.equal(parsed.stats.findingErrors, 0);
    assert.equal(parsed.stats.findingWarnings, 0);
  });

  it('supports view model filtering, pagination and detail lookup', () => {
    const parsed = parseTomcatServletConfig(sampleServer, 'server.xml');
    const vm = new TomcatServletViewModel(parsed, 'server.xml', sampleServer.length);
    assert.equal(vm.totalCount(), parsed.rows.length);
    assert.ok(vm.setFilter({ kind: 'findings' }) > 0);
    assert.equal(vm.setFilter({ text: '8009' }), 1);
    const d = vm.detail(0);
    assert.ok(d && d.name);
  });

  it('generates audit, diff, inventory markdown and csv reports', () => {
    const p1 = parseTomcatServletConfig(sampleServer, 'server.xml');
    const p2 = parseTomcatServletConfig(sampleWeb, 'web.xml');
    const audit = buildAuditMarkdown([{ fileName: 'server.xml', parsed: p1 }]);
    assert.match(audit, /Tomcat & Servlet Container Security Audit/);
    assert.match(audit, /tomcat-ajp-ghostcat-risk/);
    const diff = buildDiffMarkdown('server.xml', p1, 'web.xml', p2);
    assert.match(diff, /Tomcat & Servlet Config Diff/);
    const invMd = buildInventoryMarkdown(p1, 'server.xml');
    assert.match(invMd, /Tomcat & Servlet Inventory/);
    const invCsv = buildInventoryCsv(p1);
    assert.match(invCsv, /^name,scope,kind,value,security,risk,line/m);
  });

  it('builds strict CSP editor HTML', () => {
    const c = csp('vscode-webview://x', 'nonce123');
    assert.match(c, /default-src 'none'/);
    assert.match(c, /script-src 'nonce-nonce123'/);
    const h = editorHtml({ cspSource: 'vscode-webview://x', script: 'v.js', styleUri: 'v.css', title: 'server.xml', nonce: 'nonce123' });
    assert.match(h, /Opening server\.xml/);
  });
});
