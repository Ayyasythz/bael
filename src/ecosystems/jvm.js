'use strict';

const { projectRoot, installTimeRisk } = require('./util');

const RISK = {
  network: /\bnew\s+URL\s*\(|\bURL\s*\([^)]*\)\s*\.(readText|openStream|openConnection)|\bURI(\.create)?\s*\([^\n]*\.toURL\(\)|\bHttpClient\b|\bopenConnection\s*\(/,
  process: /\.execute\s*\(\s*\)|\bProcessBuilder\b|\bgetRuntime\s*\(\s*\)\s*\.exec/,
  exec: /\bGroovyShell\b|\bEval\.me\s*\(|\bdefineClass\s*\(/,
  benign: /(["'])git [^"'\n]*\1\s*\.execute\s*\(\s*\)|\[\s*(["'])git\2[^\]]*\]\s*\.execute\s*\(\s*\)/g,
};
const GRADLE_HOST = /^https\\?:\/\/(services|downloads)\.gradle\.org\//;
const MAVEN_HOST = /^https\\?:\/\/(repo1?\.maven\.(apache\.)?org|repo\.maven\.apache\.org|archive\.apache\.org|downloads\.apache\.org|dlcdn\.apache\.org)\//;
const AGENT = /-(javaagent|agentpath|agentlib):\S*/;

const tag = (xml, name) => xml.match(new RegExp(`<${name}>\\s*([^<]+?)\\s*</${name}>`))?.[1] || null;
const literal = (v) => (/^\d[\w.-]*$/.test(v || '') ? v : null);

function pom(ctx) {
  const xml = ctx.text.replace(/<!--[\s\S]*?-->/g, (c) => c.replace(/[^\n]/g, ' '));
  for (const m of xml.matchAll(/<dependency>([\s\S]*?)<\/dependency>/g)) {
    const g = tag(m[1], 'groupId');
    const a = tag(m[1], 'artifactId');
    if (g && a && !/\$\{/.test(g + a)) ctx.dep(`${g}:${a}`, literal(tag(m[1], 'version')), ctx.lineAt(m.index));
  }
  for (const m of xml.matchAll(/<plugin>((?:(?!<\/plugin>)[\s\S])*?<artifactId>\s*(exec-maven-plugin|maven-antrun-plugin|gmavenplus-plugin|groovy-maven-plugin)\s*<\/artifactId>[\s\S]*?)<\/plugin>/g)) {
    if (!/<phase>/.test(m[1])) continue;
    const command = m[1].replace(/<[^>]+>/g, ' ').replace(/\s+/g, ' ').trim();
    const danger = ctx.script(command);
    ctx.add(`maven-exec:${m[2]}`, danger?.sev || 'medium', `${m[2]} runs a command during the build${danger ? `: it ${danger.msg}` : ''}`, { line: ctx.lineAt(m.index) });
  }
  for (const m of xml.matchAll(/<(?:repository|pluginRepository)>[\s\S]*?<url>\s*(http:[^<\s]+)/g)) {
    ctx.add('maven-http-repo', 'medium', `Downloads artifacts over plain HTTP: ${m[1]}`, { line: ctx.lineAt(m.index) });
  }
}

function analyze(ctx) {
  const { base, rel, text, code } = ctx;
  if (base === 'pom.xml') return pom(ctx);
  if (/^(gradle|maven)-wrapper\.properties$/.test(base)) {
    const ok = base.startsWith('gradle') ? GRADLE_HOST : MAVEN_HOST;
    for (const m of text.matchAll(/^\s*(distributionUrl|wrapperUrl)\s*=\s*(\S+)/gm)) {
      if (!ok.test(m[2])) ctx.add('build-wrapper-url', 'high', `The wrapper downloads and runs its build tool from ${m[2].replace(/\\/g, '')}`, { line: ctx.lineAt(m.index) });
    }
    return;
  }
  if (base === 'gradle.properties' || /(^|\/)\.mvn\/(jvm|maven)\.config$/.test(rel)) {
    const m = text.match(AGENT);
    if (m) ctx.add('jvm-agent', 'critical', `Loads an agent into the JVM on every build: ${m[0]}`, { line: ctx.lineAt(m.index) });
    return;
  }
  if (/(^|\/)\.mvn\/extensions\.xml$/.test(rel)) return ctx.add('maven-extensions', 'medium', 'Maven core extensions: their code runs on every mvn command');
  if (/\.gradle(\.kts)?$/.test(base)) {
    const risk = installTimeRisk(code, RISK);
    if (risk.severity && risk.severity !== 'medium') ctx.add('gradle-autorun', risk.severity, `Gradle runs this script on every command and on IDE import, and it ${risk.why}`);
    for (const m of code.matchAll(/\b(?:implementation|api|compileOnly|runtimeOnly|testImplementation|annotationProcessor|kapt|ksp|classpath)[\s(]+["']([\w.-]+:[\w.-]+)(?::([^"'@]+))?["']/g)) {
      ctx.dep(m[1], literal(m[2]), ctx.lineAt(m.index));
    }
  }
}

const isManifest = (base, rel = base) => /^(pom\.xml|gradle\.properties|(gradle|maven)-wrapper\.properties)$/.test(base) || /\.gradle(\.kts)?$/.test(base) || /(^|\/)\.mvn\/(jvm\.config|maven\.config|extensions\.xml)$/.test(rel);

module.exports = {
  id: 'jvm',
  osv: 'Maven',
  isManifest,
  analyze,
  code: {
    ext: /\.(java|kt|kts|gradle|groovy|scala)$/,
    comments: '//',
    network: RISK.network,
    rules: [{ id: 'jvm-define-class', sev: 'low', re: /\bdefineClass\s*\(|\bnew\s+URLClassLoader\s*\(/, msg: 'Loads classes from data at runtime' }],
  },
  popular: [],
  tools: { mvn: {}, gradle: {} },
  classify(name, args, cwd) {
    if (!args.length && name === 'mvn') return null;
    const root = projectRoot(cwd, (f) => isManifest(f));
    return root ? { kind: args.some((a) => /^(run|test|bootRun|exec:.*|spring-boot:run)$/.test(a)) ? 'run' : 'install', root } : null;
  },
  parseSpec: (spec) => ({ name: spec, version: null }),
};
