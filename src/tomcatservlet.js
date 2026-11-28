'use strict';
// Offline static parser and security auditor for Apache Tomcat, Jetty and Jakarta EE servlet configs:
// server.xml, web.xml, context.xml, tomcat-users.xml, catalina.properties, jetty.xml.

function isPlaceholder(v) {
  const s = String(v == null ? '' : v).trim();
  return !s || /^(\$\{[^}]+\}|\$[A-Z0-9_]+|<[^>]+>|changeme|example|placeholder|xxx+|\*+)$/i.test(s);
}

function detectFormat(fileName, text) {
  const base = String(fileName || '').toLowerCase();
  if (base === 'server.xml') return 'Tomcat server.xml';
  if (base === 'web.xml') return 'Servlet web.xml';
  if (base === 'context.xml') return 'Tomcat context.xml';
  if (base === 'tomcat-users.xml') return 'Tomcat Users XML';
  if (base === 'catalina.properties') return 'Catalina Properties';
  if (base === 'jetty.xml') return 'Jetty Server XML';
  const t = String(text || '');
  if (/<Server\b/i.test(t)) return 'Tomcat server.xml';
  if (/<web-app\b/i.test(t)) return 'Servlet web.xml';
  if (/<Context\b/i.test(t)) return 'Tomcat context.xml';
  if (/<tomcat-users\b/i.test(t)) return 'Tomcat Users XML';
  if (/<Configure\b/i.test(t)) return 'Jetty Server XML';
  return 'Catalina Properties';
}

function parseXmlAttrs(attrStr) {
  const attrs = {};
  const re = /([A-Za-z0-9_.:-]+)\s*=\s*(?:"([^"]*)"|'([^']*)')/g;
  let m;
  while ((m = re.exec(attrStr)) !== null) {
    attrs[m[1]] = m[2] !== undefined ? m[2] : m[3];
  }
  return attrs;
}

function lineNumberAt(text, offset) {
  let line = 1;
  for (let i = 0; i < offset && i < text.length; i += 1) {
    if (text.charCodeAt(i) === 10) line += 1;
  }
  return line;
}

function stripXmlComments(text) {
  return String(text || '').replace(/<!--[\s\S]*?-->/g, (m) => m.replace(/[^\n]/g, ' '));
}

function parseProperties(text) {
  const lines = String(text || '').split(/\r?\n/);
  const items = [];
  for (let i = 0; i < lines.length; i += 1) {
    const trimmed = lines[i].trim();
    if (!trimmed || trimmed.startsWith('#') || trimmed.startsWith('!')) continue;
    const eq = trimmed.indexOf('=');
    if (eq < 1) continue;
    const key = trimmed.slice(0, eq).trim();
    const val = trimmed.slice(eq + 1).trim();
    items.push({
      tag: 'property',
      name: key,
      scope: 'catalina.properties',
      value: val,
      attrs: { Property: key, Value: val },
      line: i + 1,
      raw: trimmed,
      kind: 'policy',
    });
  }
  return items;
}

function parseXmlElements(text, format) {
  const clean = stripXmlComments(text);
  const items = [];

  // Self-closing or opening tags of interest
  const tagRe = /<(Server|Connector|Host|Valve|Realm|Resource|Context|user|role|init-param|cookie-config|session-config|security-constraint|error-page|Set|Call|New)\b([^>]*)>/gi;
  let m;
  while ((m = tagRe.exec(clean)) !== null) {
    const tag = m[1];
    const attrStr = m[2] || '';
    const attrs = parseXmlAttrs(attrStr);
    const line = lineNumberAt(clean, m.index);
    const tagLower = tag.toLowerCase();

    // Capture inner body for selected block elements
    let inner = '';
    if (!attrStr.trim().endsWith('/')) {
      const closeRe = new RegExp(`</${tag}\\s*>`, 'i');
      const rest = clean.slice(m.index + m[0].length);
      const cm = closeRe.exec(rest);
      if (cm) inner = rest.slice(0, cm.index);
    }

    if (tagLower === 'server') {
      items.push({
        tag,
        name: `Server:${attrs.port || 'default'}`,
        scope: 'Server',
        value: `port=${attrs.port || ''} shutdown=${attrs.shutdown || ''}`.trim(),
        attrs,
        line,
        raw: m[0],
        kind: 'connector',
      });
    } else if (tagLower === 'connector') {
      const proto = attrs.protocol || 'HTTP/1.1';
      items.push({
        tag,
        name: `Connector:${attrs.port || '?'}`,
        scope: proto,
        value: Object.entries(attrs).map(([k, v]) => `${k}=${v}`).join(' '),
        attrs,
        line,
        raw: m[0],
        kind: 'connector',
      });
    } else if (tagLower === 'resource') {
      items.push({
        tag,
        name: attrs.name || 'JNDI Resource',
        scope: attrs.type || 'Resource',
        value: attrs.url || attrs.driverClassName || Object.entries(attrs).map(([k, v]) => `${k}=${v}`).join(' '),
        attrs,
        line,
        raw: m[0],
        kind: 'connector',
      });
    } else if (tagLower === 'valve' || tagLower === 'realm' || tagLower === 'host' || tagLower === 'context') {
      const cls = attrs.className ? attrs.className.split('.').pop() : (attrs.name || tag);
      items.push({
        tag,
        name: `${tag}:${cls}`,
        scope: tag,
        value: Object.entries(attrs).filter(([k]) => k !== 'className').map(([k, v]) => `${k}=${v}`).join(' ') || cls,
        attrs,
        line,
        raw: m[0],
        kind: 'policy',
      });
    } else if (tagLower === 'user') {
      items.push({
        tag,
        name: `user:${attrs.username || 'unknown'}`,
        scope: 'tomcat-users',
        value: `roles=${attrs.roles || ''}`,
        attrs,
        line,
        raw: m[0],
        kind: 'policy',
      });
    } else if (tagLower === 'init-param') {
      const pn = /<param-name>\s*([^<]+?)\s*<\/param-name>/i.exec(inner);
      const pv = /<param-value>\s*([^<]*?)\s*<\/param-value>/i.exec(inner);
      if (pn) {
        const k = pn[1].trim();
        const v = pv ? pv[1].trim() : '';
        items.push({
          tag,
          name: k,
          scope: 'init-param',
          value: v,
          attrs: { 'param-name': k, 'param-value': v },
          line,
          raw: `${m[0]}${inner.trim().slice(0, 160)}</init-param>`,
          kind: 'policy',
        });
      }
    } else if (tagLower === 'cookie-config') {
      const ho = /<http-only>\s*([^<]+?)\s*<\/http-only>/i.exec(inner);
      const sec = /<secure>\s*([^<]+?)\s*<\/secure>/i.exec(inner);
      const httpOnly = ho ? ho[1].trim().toLowerCase() : 'missing';
      const secure = sec ? sec[1].trim().toLowerCase() : 'missing';
      items.push({
        tag,
        name: 'cookie-config',
        scope: 'session-config',
        value: `http-only=${httpOnly} secure=${secure}`,
        attrs: { 'http-only': httpOnly, secure },
        line,
        raw: `${m[0]}${inner.trim().slice(0, 200)}</cookie-config>`,
        kind: 'policy',
      });
    } else if (tagLower === 'set' && format === 'Jetty Server XML') {
      const val = inner.replace(/<[^>]+>/g, '').trim();
      if (attrs.name) {
        items.push({
          tag,
          name: attrs.name,
          scope: 'Jetty Set',
          value: val,
          attrs: { name: attrs.name, value: val },
          line,
          raw: `${m[0]}${val}</Set>`,
          kind: /port|host|ssl/i.test(attrs.name) ? 'connector' : 'policy',
        });
      }
    }
  }
  return items;
}

function parseTomcatServletConfig(input, fileName = 'server.xml') {
  const text = Buffer.isBuffer(input) ? input.toString('utf8') : String(input || '');
  const totalLines = text ? text.split(/\r?\n/).length : 0;
  const format = detectFormat(fileName, text);

  const rawItems = format === 'Catalina Properties' ? parseProperties(text) : parseXmlElements(text, format);
  const findings = [];
  const rows = [];

  function addFinding(row, severity, rule, message) {
    const f = { severity, rule, scope: row.scope, key: row.name, line: row.line, message };
    findings.push(f);
    row.findings.push(f);
    if (severity === 'error') row.errorCount += 1;
    else row.warningCount += 1;
  }

  for (let idx = 0; idx < rawItems.length; idx += 1) {
    const it = rawItems[idx];
    const tagLower = it.tag.toLowerCase();
    const a = it.attrs || {};

    const row = {
      index: idx,
      line: it.line,
      name: it.name,
      scope: it.scope,
      kind: it.kind,
      value: it.value,
      badge: it.kind === 'connector' ? 'Connector' : 'Policy',
      raw: it.raw,
      findings: [],
      errorCount: 0,
      warningCount: 0,
      attrs: { Format: format, Element: it.tag, ...a, Line: String(it.line) },
    };

    // 1. Default shutdown port / command
    if (tagLower === 'server') {
      if (String(a.port || '') !== '-1' && String(a.shutdown || '').toUpperCase() === 'SHUTDOWN') {
        addFinding(row, 'error', 'tomcat-default-shutdown-command', 'Server uses default shutdown="SHUTDOWN" on an open port; set port="-1" or a strong non-default shutdown token.');
      }
    }

    // 2. Connector checks (Ghostcat AJP, weak TLS, unencrypted HTTP, xpoweredBy)
    if (tagLower === 'connector') {
      const proto = String(a.protocol || 'HTTP/1.1');
      if (/AJP/i.test(proto)) {
        const secReq = String(a.secretRequired || '').toLowerCase();
        if (secReq === 'false' || (!a.secret && secReq !== 'true')) {
          addFinding(row, 'error', 'tomcat-ajp-ghostcat-risk', 'AJP connector lacks secretRequired="true" and a strong secret (Ghostcat CVE-2020-1938 exposure).');
        }
        if (String(a.address || '') === '0.0.0.0' || !a.address) {
          addFinding(row, 'warning', 'tomcat-ajp-exposed-address', 'AJP connector is not restricted to 127.0.0.1/::1.');
        }
      }
      const sslEnabled = String(a.SSLEnabled || '').toLowerCase() === 'true';
      const scheme = String(a.scheme || '').toLowerCase();
      if (!sslEnabled && scheme !== 'https' && !/AJP/i.test(proto) && !a.redirectPort) {
        addFinding(row, 'warning', 'tomcat-http-no-redirect', `Plain HTTP connector on port ${a.port || '?'} has no redirectPort to HTTPS.`);
      }
      const tlsProto = `${a.sslProtocol || ''} ${a.sslEnabledProtocols || ''} ${a.protocols || ''}`;
      if (/\b(SSLv2|SSLv3|TLSv1\.0|TLSv1\.1|TLSv1(?!\.2|\.3))\b/i.test(tlsProto)) {
        addFinding(row, 'error', 'tomcat-weak-tls-protocol', `Connector enables deprecated SSL/TLS protocol (${tlsProto.trim()}); restrict to TLSv1.2+TLSv1.3.`);
      }
      if (String(a.xpoweredBy || '').toLowerCase() === 'true') {
        addFinding(row, 'warning', 'tomcat-xpoweredby-exposed', 'Connector exposes X-Powered-By header; set xpoweredBy="false".');
      }
    }

    // 3. Host autoDeploy / deployXML
    if (tagLower === 'host') {
      if (String(a.autoDeploy || '').toLowerCase() === 'true') {
        addFinding(row, 'warning', 'tomcat-autodeploy-enabled', 'Host has autoDeploy="true"; disable autoDeploy in production.');
      }
    }

    // 4. ErrorReportValve exposing stack traces or server version
    if (tagLower === 'valve' && /ErrorReportValve/i.test(String(a.className || ''))) {
      if (String(a.showReport || '').toLowerCase() === 'true' || String(a.showServerInfo || '').toLowerCase() === 'true') {
        addFinding(row, 'error', 'tomcat-error-valve-info-leak', 'ErrorReportValve leaks stack traces or Tomcat version (showReport/showServerInfo="true").');
      }
    }

    // 5. JNDI Resource plaintext password
    if (tagLower === 'resource') {
      if (a.password && !isPlaceholder(a.password)) {
        addFinding(row, 'error', 'tomcat-jndi-plaintext-password', `JNDI Resource "${a.name || '?'}" contains a hardcoded plaintext password.`);
      }
    }

    // 6. Context privileged="true" or useHttpOnly="false"
    if (tagLower === 'context') {
      if (String(a.privileged || '').toLowerCase() === 'true') {
        addFinding(row, 'error', 'tomcat-context-privileged', 'Context sets privileged="true", granting container servlet access.');
      }
      if (String(a.useHttpOnly || '').toLowerCase() === 'false') {
        addFinding(row, 'error', 'tomcat-cookie-httponly-disabled', 'Context disables HttpOnly session cookies (useHttpOnly="false").');
      }
    }

    // 7. tomcat-users.xml plaintext passwords and manager/admin roles
    if (tagLower === 'user') {
      if (a.password && !isPlaceholder(a.password)) {
        addFinding(row, 'error', 'tomcat-user-plaintext-password', `Tomcat user "${a.username || '?'}" has a hardcoded plaintext password.`);
      }
      if (/\b(manager-gui|admin-gui|manager-script|manager-jmx)\b/i.test(String(a.roles || ''))) {
        addFinding(row, 'warning', 'tomcat-manager-role-enabled', `Tomcat user "${a.username || '?'}" has privileged manager/admin role (${a.roles}).`);
      }
    }

    // 8. web.xml init-param checks (listings=true, CORS *, debug>0)
    if (tagLower === 'init-param') {
      const pn = String(a['param-name'] || '').toLowerCase();
      const pv = String(a['param-value'] || '').trim().toLowerCase();
      if (pn === 'listings' && pv === 'true') {
        addFinding(row, 'error', 'servlet-directory-listings-enabled', 'DefaultServlet directory listings are enabled (listings=true).');
      }
      if (pn === 'cors.allowed.origins' && pv === '*') {
        addFinding(row, 'error', 'servlet-cors-wildcard', 'CORS filter allows wildcard origin "*".');
      }
      if (pn === 'debug' && Number(pv) > 0) {
        addFinding(row, 'warning', 'servlet-debug-enabled', `Servlet debug parameter is enabled (debug=${pv}).`);
      }
    }

    // 9. web.xml cookie-config
    if (tagLower === 'cookie-config') {
      if (a['http-only'] !== 'true') {
        addFinding(row, 'error', 'servlet-cookie-missing-httponly', 'Session cookie-config does not enforce <http-only>true</http-only>.');
      }
      if (a.secure !== 'true') {
        addFinding(row, 'error', 'servlet-cookie-missing-secure', 'Session cookie-config does not enforce <secure>true</secure>.');
      }
    }

    // 10. Jetty Server XML checks
    if (tagLower === 'set' && format === 'Jetty Server XML') {
      const k = String(a.name || '').toLowerCase();
      const v = String(a.value || '').toLowerCase();
      if (k === 'sendserverversion' && v === 'true') {
        addFinding(row, 'warning', 'jetty-send-server-version', 'Jetty exposes Server header version (sendServerVersion=true).');
      }
      if (k === 'sendstacktrace' && v === 'true') {
        addFinding(row, 'error', 'jetty-send-stacktrace', 'Jetty leaks stack traces in error responses (sendStackTrace=true).');
      }
      if ((k === 'keystorepassword' || k === 'keymanagerpassword') && !isPlaceholder(a.value)) {
        addFinding(row, 'error', 'jetty-plaintext-keystore-password', `Jetty ${a.name} contains a hardcoded plaintext password.`);
      }
    }

    // 11. catalina.properties checks
    if (tagLower === 'property') {
      const k = String(a.Property || '').toLowerCase();
      const v = String(a.Value || '').toLowerCase();
      if (k === 'tomcat.util.http.parser.httpparser.requesttargetallow' && v) {
        addFinding(row, 'warning', 'catalina-relaxed-request-target', 'catalina.properties relaxes HTTP request target characters, increasing smuggling risk.');
      }
      if (k.includes('password') && !isPlaceholder(a.Value)) {
        addFinding(row, 'error', 'catalina-plaintext-password', `Hardcoded password in catalina.properties key ${a.Property}.`);
      }
    }

    row.risk = row.errorCount > 0 ? 'error' : (row.warningCount > 0 ? 'warning' : 'ok');
    row.security = row.errorCount > 0
      ? `${row.errorCount} error${row.errorCount > 1 ? 's' : ''}`
      : (row.warningCount > 0 ? `${row.warningCount} warning${row.warningCount > 1 ? 's' : ''}` : 'OK');
    rows.push(row);
  }

  const connectors = rows.filter((r) => r.kind === 'connector');
  const policies = rows.filter((r) => r.kind === 'policy');
  const findingErrors = findings.filter((f) => f.severity === 'error').length;
  const findingWarnings = findings.filter((f) => f.severity === 'warning').length;

  return {
    meta: { format, fileName },
    totalLines,
    rows,
    connectors,
    policies,
    findings,
    stats: {
      rowCount: rows.length,
      connectorCount: connectors.length,
      policyCount: policies.length,
      findingErrors,
      findingWarnings,
    },
  };
}

function buildAuditMarkdown(entries) {
  const lines = ['# Tomcat & Servlet Container Security Audit', ''];
  let totalErrors = 0;
  let totalWarnings = 0;
  for (const e of entries) {
    totalErrors += e.parsed.stats.findingErrors;
    totalWarnings += e.parsed.stats.findingWarnings;
  }
  lines.push(`- **Files scanned:** ${entries.length}`);
  lines.push(`- **Errors:** ${totalErrors}`);
  lines.push(`- **Warnings:** ${totalWarnings}`, '');

  for (const e of entries) {
    const p = e.parsed;
    lines.push(`## ${e.fileName} (${p.meta.format})`, '');
    lines.push(`- Parsed elements: ${p.stats.rowCount} | Connectors/Resources: ${p.stats.connectorCount} | Policy items: ${p.stats.policyCount}`);
    lines.push(`- Findings: ${p.stats.findingErrors} error(s), ${p.stats.findingWarnings} warning(s)`, '');
    if (p.findings.length) {
      lines.push('| Severity | Rule | Scope | Line | Message |');
      lines.push('| --- | --- | --- | ---: | --- |');
      for (const f of p.findings) {
        lines.push(`| ${f.severity.toUpperCase()} | \`${f.rule}\` | ${f.scope} | ${f.line} | ${f.message.replace(/\|/g, '\\|')} |`);
      }
      lines.push('');
    } else {
      lines.push('No security findings detected.', '');
    }
  }
  return lines.join('\n');
}

function buildDiffMarkdown(leftName, leftParsed, rightName, rightParsed) {
  const lines = ['# Tomcat & Servlet Config Diff', '', `- **Left:** ${leftName} (${leftParsed.meta.format})`, `- **Right:** ${rightName} (${rightParsed.meta.format})`, ''];
  const lMap = new Map(leftParsed.rows.map((r) => [`${r.scope}.${r.name}`, r.value]));
  const rMap = new Map(rightParsed.rows.map((r) => [`${r.scope}.${r.name}`, r.value]));
  const keys = Array.from(new Set([...lMap.keys(), ...rMap.keys()])).sort();
  lines.push('| Element | Left | Right | Status |');
  lines.push('| --- | --- | --- | --- |');
  for (const k of keys) {
    const lv = lMap.has(k) ? lMap.get(k) : '_(absent)_';
    const rv = rMap.has(k) ? rMap.get(k) : '_(absent)_';
    const status = lv === rv ? 'Unchanged' : (!lMap.has(k) ? 'Added' : (!rMap.has(k) ? 'Removed' : 'Changed'));
    lines.push(`| \`${k}\` | ${String(lv).replace(/\|/g, '\\|')} | ${String(rv).replace(/\|/g, '\\|')} | ${status} |`);
  }
  lines.push('');
  lines.push(`**Findings delta:** Left ${leftParsed.stats.findingErrors}E/${leftParsed.stats.findingWarnings}W vs Right ${rightParsed.stats.findingErrors}E/${rightParsed.stats.findingWarnings}W`);
  return lines.join('\n');
}

function buildInventoryMarkdown(parsed, fileName) {
  const lines = [`# Tomcat & Servlet Inventory: ${fileName}`, '', `- **Format:** ${parsed.meta.format}`, `- **Rows:** ${parsed.stats.rowCount}`, `- **Findings:** ${parsed.stats.findingErrors} error(s), ${parsed.stats.findingWarnings} warning(s)`, ''];
  lines.push('| Element | Scope | Kind | Value | Security | Line |');
  lines.push('| --- | --- | --- | --- | --- | ---: |');
  for (const r of parsed.rows) {
    lines.push(`| \`${r.name}\` | ${r.scope} | ${r.kind} | ${r.value.replace(/\|/g, '\\|')} | ${r.security} | ${r.line} |`);
  }
  return lines.join('\n');
}

function csvCell(v) {
  const s = String(v == null ? '' : v);
  return /[",\r\n]/.test(s) ? `"${s.replace(/"/g, '""')}"` : s;
}

function buildInventoryCsv(parsed) {
  const out = ['name,scope,kind,value,security,risk,line'];
  for (const r of parsed.rows) {
    out.push([r.name, r.scope, r.kind, r.value, r.security, r.risk, r.line].map(csvCell).join(','));
  }
  return out.join('\n') + '\n';
}

module.exports = {
  parseTomcatServletConfig,
  buildAuditMarkdown,
  buildDiffMarkdown,
  buildInventoryMarkdown,
  buildInventoryCsv,
};
