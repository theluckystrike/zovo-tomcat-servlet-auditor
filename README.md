# Tomcat & Servlet Auditor for VS Code

Inspect `server.xml`, `web.xml`, `context.xml`, `tomcat-users.xml`, `catalina.properties` and `jetty.xml` files in VS Code with zero network calls. Java and Jakarta EE servlet container configs often expose AJP connectors vulnerable to Ghostcat (`secretRequired="false"`), default shutdown ports (`port="8005"` with `shutdown="SHUTDOWN"`), legacy `TLSv1` or `SSLv3` protocols, plaintext JNDI datasource passwords in `context.xml`, `manager-gui` or `admin-gui` accounts in `tomcat-users.xml`, directory listing (`listings=true`), missing `http-only` or `secure` session cookie flags, and verbose `showReport="true"` error valves. This extension parses Tomcat and Jetty configs statically in plain JavaScript without running a JVM or cloud services.

![Tomcat & Servlet Auditor showing parsed connectors, JNDI resources, servlet settings and security findings](https://github.com/theluckystrike/zovo-tomcat-servlet-auditor/raw/HEAD/images/screenshot.png)

## What it opens

- Apache Tomcat server and context configurations (`server.xml`, `context.xml`).
- Java and Jakarta EE deployment descriptors (`web.xml`).
- Tomcat realm user accounts and Catalina properties (`tomcat-users.xml`, `catalina.properties`).
- Eclipse Jetty server configuration (`jetty.xml`).

## The free part

- Summary bar shows config format, connector/resource count, security option count and findings.
- Config table lists every parsed connector, valve, JNDI resource, user account, servlet parameter and property with scope, value and risk status.
- Connectors & Resources view highlights HTTP/AJP ports, TLS settings, shutdown ports and JNDI datasources.
- Security & Policy view lists session cookies, CORS filters, error valves, realm roles and directory listing flags.
- Findings view flags Ghostcat AJP connectors without `secretRequired="true"`, default shutdown port/command, weak TLS/SSL protocols, unencrypted HTTP connectors, plaintext `tomcat-users.xml` or JNDI passwords, `manager-gui`/`admin-gui` roles, `listings=true`, missing `http-only`/`secure` cookie flags, wildcard CORS and verbose error valves.

## The Pro tools, with 1 free try

Pro adds the audit, diff and export steps. Generate a Markdown security audit for one Tomcat or Jetty config or a folder, compare two `server.xml`, `web.xml` or `context.xml` files in Markdown, or export Markdown and CSV servlet inventories locally. Your first try of each Pro tool is free. Zovo Pro is USD 19 once, and the team licence is USD 59.

## Why not plain text

Enterprise Java and platform teams maintain `server.xml`, `web.xml`, `context.xml` and `jetty.xml` across production application servers and legacy clusters. A local auditor puts Ghostcat AJP exposure, weak TLS ciphers, plaintext JNDI credentials and missing cookie flags on one screen without starting Tomcat or sending configs over the network.

## More tools by Zovo

See full docs and install options at [vscode.zovo.one/extensions/zovo-tomcat-servlet-auditor/](https://vscode.zovo.one/extensions/zovo-tomcat-servlet-auditor/), browse Open VSX builds at [vscode.zovo.one/open-vsx/](https://vscode.zovo.one/open-vsx/), check team licensing at [vscode.zovo.one/enterprise/](https://vscode.zovo.one/enterprise/), or view [Zovo Pro](https://vscode.zovo.one/pro/).

Related offline Zovo tools include [Maven Settings & JVM Auditor](https://open-vsx.org/extension/zovo/zovo-maven-settings-jvm-auditor), [Log4j & Logback Auditor](https://open-vsx.org/extension/zovo/zovo-log4j-logback-auditor) and [Spring & Quarkus Config Viewer](https://open-vsx.org/extension/zovo/zovo-spring-quarkus-config-viewer).
