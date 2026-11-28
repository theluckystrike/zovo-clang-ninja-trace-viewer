'use strict';
// Offline parser and auditor for Clang -ftime-trace JSON, compile_commands.json and .ninja_log files.

const LOCAL_PATH_RE = /(?:^|[\s"'=:])((?:\/Users\/|\/home\/|[A-Za-z]:\\Users\\)[^\s"';,)]+)/;
const SECRET_RE = /(?:(?:API_KEY|API_TOKEN|SECRET|PASSWORD|PASSWD|AUTH_TOKEN|PRIVATE_KEY)\s*=\s*['"]?[A-Za-z0-9._-]{8,}|(?:ghp|gho|github_pat)_[A-Za-z0-9_]{12,}|sk-(?:live|test|proj)-[A-Za-z0-9_-]{10,}|AKIA[0-9A-Z]{16}|Bearer\s+[A-Za-z0-9._-]{16,}|(?:postgres|mysql|mongodb):\/\/[^:\s]+:[^@\s]+@)/i;

const UNSAFE_FLAGS = [
  { re: /(?:^|\s)-fno-stack-protector(?:\s|$)/, severity: 'error', desc: 'Disables stack smashing protection (-fno-stack-protector).' },
  { re: /(?:^|\s)-D_FORTIFY_SOURCE=0(?:\s|$)/, severity: 'error', desc: 'Disables libc buffer overflow fortification (-D_FORTIFY_SOURCE=0).' },
  { re: /(?:^|\s)-z\s*execstack(?:\s|$)/, severity: 'error', desc: 'Marks stack executable (-z execstack).' },
  { re: /(?:^|\s)-Wno-error=format-security(?:\s|$)/, severity: 'error', desc: 'Suppresses format-string security errors (-Wno-error=format-security).' },
  { re: /(?:^|\s)-fpermissive(?:\s|$)/, severity: 'warning', desc: 'Downgrades C++ type/standard errors to warnings (-fpermissive).' },
  { re: /(?:^|\s)-w(?:\s|$)/, severity: 'warning', desc: 'Suppresses all compiler warnings (-w).' },
];

function fmtMs(ms) {
  const v = Number(ms) || 0;
  if (v >= 60000) return `${(v / 60000).toFixed(2)} m`;
  if (v >= 1000) return `${(v / 1000).toFixed(2)} s`;
  if (v >= 1) return `${v.toFixed(1)} ms`;
  return `${(v * 1000).toFixed(0)} us`;
}

function csvCell(v) {
  const s = String(v == null ? '' : v);
  return /[",\r\n]/.test(s) ? `"${s.replace(/"/g, '""')}"` : s;
}

function highestRisk(findings) {
  if (findings.some((f) => f.severity === 'error')) return 'error';
  if (findings.some((f) => f.severity === 'warning')) return 'warning';
  return 'ok';
}

function summarizeSecurity(findings) {
  const errs = findings.filter((f) => f.severity === 'error').length;
  const warns = findings.filter((f) => f.severity === 'warning').length;
  if (!errs && !warns) return 'ok';
  const parts = [];
  if (errs) parts.push(`${errs} error${errs === 1 ? '' : 's'}`);
  if (warns) parts.push(`${warns} warning${warns === 1 ? '' : 's'}`);
  return parts.join(', ');
}

function scanTextFindings(text, scope, line) {
  const out = [];
  if (!text) return out;
  if (SECRET_RE.test(text)) {
    out.push({
      severity: 'error',
      rule: 'EMBEDDED_SECRET',
      scope,
      line,
      message: `Potential credential or secret token embedded in ${scope}.`,
    });
  }
  const m = LOCAL_PATH_RE.exec(text);
  if (m) {
    out.push({
      severity: 'warning',
      rule: 'LOCAL_PATH_LEAK',
      scope,
      line,
      message: `Local workstation path leaked (${m[1].slice(0, 60)}).`,
    });
  }
  return out;
}

function parseTimeTrace(obj, fileName) {
  const events = Array.isArray(obj.traceEvents) ? obj.traceEvents : [];
  const complete = events.filter((e) => e && e.ph === 'X' && typeof e.dur === 'number');
  const totals = complete.filter((e) => /^Total\s+/i.test(String(e.name || '')));
  const detailed = complete.filter((e) => !/^Total\s+/i.test(String(e.name || '')));

  const totalDurUs = complete.reduce((mx, e) => {
    const n = String(e.name || '');
    if (n === 'ExecuteCompiler' || n === 'Total ExecuteCompiler') return Math.max(mx, e.dur);
    return mx;
  }, 0) || detailed.reduce((sum, e) => sum + (Number(e.dur) || 0), 0) || 1;

  const sortedDetailed = detailed.slice().sort((a, b) => (b.dur || 0) - (a.dur || 0));
  const rows = [];
  const hotspots = [];
  const runtime = [];
  const allFindings = [];
  let idx = 0;

  for (let i = 0; i < sortedDetailed.length; i += 1) {
    const ev = sortedDetailed[i];
    const name = String(ev.name || 'event');
    const detail = (ev.args && (ev.args.detail || ev.args.file || ev.args.symbol)) ? String(ev.args.detail || ev.args.file || ev.args.symbol) : name;
    const durMs = (Number(ev.dur) || 0) / 1000;
    const sharePct = `${Math.min(100, (Number(ev.dur) / totalDurUs) * 100).toFixed(1)}%`;
    const findings = [];

    if (/Instantiate|ParseTemplate/i.test(name)) {
      if (durMs >= 500) {
        findings.push({ severity: 'error', rule: 'SLOW_TEMPLATE_INSTANTIATION', scope: detail, line: i + 1, message: `Template phase ${name} took ${fmtMs(durMs)} (>= 500 ms).` });
      } else if (durMs >= 200) {
        findings.push({ severity: 'warning', rule: 'SLOW_TEMPLATE_INSTANTIATION', scope: detail, line: i + 1, message: `Template phase ${name} took ${fmtMs(durMs)} (>= 200 ms).` });
      }
    }
    if (/^(Source|ParseClass|ParseFunctionDefinition)$/i.test(name)) {
      if (durMs >= 500) {
        findings.push({ severity: 'error', rule: 'HEAVY_HEADER_PARSE', scope: detail, line: i + 1, message: `Header or parse unit ${detail} took ${fmtMs(durMs)} (>= 500 ms); consider PCH or include pruning.` });
      } else if (durMs >= 200) {
        findings.push({ severity: 'warning', rule: 'HEAVY_HEADER_PARSE', scope: detail, line: i + 1, message: `Header or parse unit ${detail} took ${fmtMs(durMs)} (>= 200 ms).` });
      }
    }
    findings.push(...scanTextFindings(JSON.stringify(ev.args || {}), detail, i + 1));

    const risk = highestRisk(findings);
    const row = {
      index: idx,
      line: i + 1,
      name: detail,
      scope: name,
      kind: 'hotspot',
      badge: name.slice(0, 18),
      value: `${fmtMs(durMs)} (${sharePct})`,
      durationMs: durMs,
      sharePct,
      risk,
      security: summarizeSecurity(findings),
      errorCount: findings.filter((f) => f.severity === 'error').length,
      warningCount: findings.filter((f) => f.severity === 'warning').length,
      findings,
      attrs: {
        Phase: name,
        Detail: detail,
        Duration: fmtMs(durMs),
        Share: sharePct,
        TimestampUs: String(ev.ts || 0),
        PID: String(ev.pid || 0),
      },
      raw: JSON.stringify(ev, null, 2),
    };
    rows.push(row);
    hotspots.push({ index: idx, name: detail, scope: name, selfSize: fmtMs(durMs), sharePct, risk });
    allFindings.push(...findings);
    idx += 1;
  }

  for (let i = 0; i < totals.length; i += 1) {
    const ev = totals[i];
    const durMs = (Number(ev.dur) || 0) / 1000;
    const count = ev.args && ev.args.count != null ? `${ev.args.count} calls` : 'total';
    const row = {
      index: idx,
      line: i + 1,
      name: String(ev.name),
      scope: 'phase-total',
      kind: 'runtime',
      badge: 'TOTAL',
      value: `${fmtMs(durMs)} · ${count}`,
      durationMs: durMs,
      sharePct: `${Math.min(100, (Number(ev.dur) / totalDurUs) * 100).toFixed(1)}%`,
      risk: 'ok',
      security: 'ok',
      errorCount: 0,
      warningCount: 0,
      findings: [],
      attrs: {
        Phase: String(ev.name),
        Duration: fmtMs(durMs),
        Count: count,
        AvgUs: ev.args && ev.args['avg ms'] != null ? `${ev.args['avg ms']} ms` : '-',
      },
      raw: JSON.stringify(ev, null, 2),
    };
    rows.push(row);
    runtime.push({ index: idx, badge: 'TOTAL', name: row.name, scope: 'phase-total', value: row.value });
    idx += 1;
  }

  const metaRow = {
    index: idx,
    line: 1,
    name: 'trace_summary',
    scope: fileName,
    kind: 'runtime',
    badge: 'META',
    value: `${events.length} events · ${fmtMs(totalDurUs / 1000)}`,
    durationMs: totalDurUs / 1000,
    sharePct: '100%',
    risk: 'ok',
    security: 'ok',
    errorCount: 0,
    warningCount: 0,
    findings: [],
    attrs: {
      Format: 'Clang -ftime-trace',
      Events: String(events.length),
      TotalDuration: fmtMs(totalDurUs / 1000),
      BeginningOfTime: String(obj.beginningOfTime || '-'),
    },
    raw: JSON.stringify({ beginningOfTime: obj.beginningOfTime || null, eventCount: events.length }, null, 2),
  };
  rows.push(metaRow);
  runtime.push({ index: idx, badge: 'META', name: metaRow.name, scope: fileName, value: metaRow.value });

  return {
    meta: {
      format: 'Clang -ftime-trace',
      duration: fmtMs(totalDurUs / 1000),
      totalMs: totalDurUs / 1000,
      eventCount: events.length,
    },
    totalLines: events.length,
    rows,
    hotspots,
    runtime,
    findings: allFindings,
    stats: {
      rowCount: rows.length,
      hotspotCount: hotspots.length,
      runtimeCount: runtime.length,
      findingErrors: allFindings.filter((f) => f.severity === 'error').length,
      findingWarnings: allFindings.filter((f) => f.severity === 'warning').length,
    },
  };
}

function parseCompileCommands(arr, fileName) {
  const rows = [];
  const hotspots = [];
  const runtime = [];
  const allFindings = [];
  const compilerCounts = {};
  let idx = 0;

  for (let i = 0; i < arr.length; i += 1) {
    const entry = arr[i] || {};
    const cmd = Array.isArray(entry.arguments) ? entry.arguments.join(' ') : String(entry.command || '');
    const file = String(entry.file || `unit-${i + 1}`);
    const dir = String(entry.directory || '');
    const compiler = (cmd.trim().split(/\s+/)[0] || 'cc').split(/[\\/]/).pop();
    compilerCounts[compiler] = (compilerCounts[compiler] || 0) + 1;

    const findings = [];
    for (const rule of UNSAFE_FLAGS) {
      if (rule.re.test(cmd)) {
        findings.push({
          severity: rule.severity,
          rule: 'UNSAFE_COMPILER_FLAG',
          scope: file,
          line: i + 1,
          message: rule.desc,
        });
      }
    }
    if (/(?:^|\s)-O0(?:\s|$)/.test(cmd) && /release|prod/i.test(`${dir} ${entry.output || ''}`)) {
      findings.push({
        severity: 'warning',
        rule: 'UNSAFE_COMPILER_FLAG',
        scope: file,
        line: i + 1,
        message: 'Unoptimized -O0 flag used in a release/production build target.',
      });
    }
    findings.push(...scanTextFindings(`${cmd} ${dir} ${file}`, file, i + 1));

    const optMatch = cmd.match(/(?:^|\s)(-O[0-3sgzfast]+)(?:\s|$)/);
    const stdMatch = cmd.match(/(?:^|\s)(-std=[^\s]+)(?:\s|$)/);
    const optLabel = optMatch ? optMatch[1] : 'default';
    const stdLabel = stdMatch ? stdMatch[1] : 'default';
    const risk = highestRisk(findings);

    const row = {
      index: idx,
      line: i + 1,
      name: file.split(/[\\/]/).pop() || file,
      scope: dir || fileName,
      kind: 'hotspot',
      badge: compiler.slice(0, 16),
      value: `${optLabel} · ${stdLabel}`,
      durationMs: 0,
      sharePct: `${arr.length ? (100 / arr.length).toFixed(1) : '0.0'}%`,
      risk,
      security: summarizeSecurity(findings),
      errorCount: findings.filter((f) => f.severity === 'error').length,
      warningCount: findings.filter((f) => f.severity === 'warning').length,
      findings,
      attrs: {
        File: file,
        Directory: dir,
        Compiler: compiler,
        Optimization: optLabel,
        Standard: stdLabel,
        Output: String(entry.output || '-'),
      },
      raw: JSON.stringify(entry, null, 2),
    };
    rows.push(row);
    hotspots.push({ index: idx, name: row.name, scope: compiler, selfSize: optLabel, sharePct: stdLabel, risk });
    allFindings.push(...findings);
    idx += 1;
  }

  for (const [comp, cnt] of Object.entries(compilerCounts)) {
    const row = {
      index: idx,
      line: 1,
      name: `compiler:${comp}`,
      scope: fileName,
      kind: 'runtime',
      badge: 'COMPILER',
      value: `${cnt} translation unit${cnt === 1 ? '' : 's'}`,
      durationMs: 0,
      sharePct: `${arr.length ? ((cnt / arr.length) * 100).toFixed(1) : '0.0'}%`,
      risk: 'ok',
      security: 'ok',
      errorCount: 0,
      warningCount: 0,
      findings: [],
      attrs: { Compiler: comp, Units: String(cnt) },
      raw: JSON.stringify({ compiler: comp, units: cnt }, null, 2),
    };
    rows.push(row);
    runtime.push({ index: idx, badge: 'COMPILER', name: row.name, scope: fileName, value: row.value });
    idx += 1;
  }

  return {
    meta: {
      format: 'Compilation Database',
      duration: `${arr.length} units`,
      totalMs: 0,
      eventCount: arr.length,
    },
    totalLines: arr.length,
    rows,
    hotspots,
    runtime,
    findings: allFindings,
    stats: {
      rowCount: rows.length,
      hotspotCount: hotspots.length,
      runtimeCount: runtime.length,
      findingErrors: allFindings.filter((f) => f.severity === 'error').length,
      findingWarnings: allFindings.filter((f) => f.severity === 'warning').length,
    },
  };
}

function parseNinjaLog(text, fileName) {
  const lines = text.split(/\r?\n/);
  const entries = [];
  let version = 'v5';
  for (let i = 0; i < lines.length; i += 1) {
    const raw = lines[i].trim();
    if (!raw) continue;
    if (raw.startsWith('#')) {
      const vm = raw.match(/v(\d+)/i);
      if (vm) version = `v${vm[1]}`;
      continue;
    }
    const cols = raw.split('\t');
    if (cols.length < 4) continue;
    const startMs = Number(cols[0]) || 0;
    const endMs = Number(cols[1]) || 0;
    const mtime = cols[2] || '';
    const output = cols[3] || `target-${i + 1}`;
    const cmdHash = cols[4] || '';
    const durMs = Math.max(0, endMs - startMs);
    entries.push({ line: i + 1, startMs, endMs, mtime, output, cmdHash, durMs, raw });
  }

  entries.sort((a, b) => b.durMs - a.durMs);
  const wallMs = entries.reduce((mx, e) => Math.max(mx, e.endMs), 0);
  const sumMs = entries.reduce((s, e) => s + e.durMs, 0) || 1;
  const rows = [];
  const hotspots = [];
  const runtime = [];
  const allFindings = [];
  let idx = 0;

  for (const e of entries) {
    const sharePct = `${Math.min(100, (e.durMs / sumMs) * 100).toFixed(1)}%`;
    const findings = [];
    if (e.durMs >= 10000) {
      findings.push({ severity: 'error', rule: 'SLOW_NINJA_TARGET', scope: e.output, line: e.line, message: `Target ${e.output} took ${fmtMs(e.durMs)} (>= 10 s).` });
    } else if (e.durMs >= 3000) {
      findings.push({ severity: 'warning', rule: 'SLOW_NINJA_TARGET', scope: e.output, line: e.line, message: `Target ${e.output} took ${fmtMs(e.durMs)} (>= 3 s).` });
    }
    findings.push(...scanTextFindings(e.output, e.output, e.line));

    const ext = e.output.includes('.') ? e.output.split('.').pop().toUpperCase().slice(0, 10) : 'TARGET';
    const risk = highestRisk(findings);
    const row = {
      index: idx,
      line: e.line,
      name: e.output,
      scope: `ninja ${version}`,
      kind: 'hotspot',
      badge: ext,
      value: `${fmtMs(e.durMs)} (${sharePct})`,
      durationMs: e.durMs,
      sharePct,
      risk,
      security: summarizeSecurity(findings),
      errorCount: findings.filter((f) => f.severity === 'error').length,
      warningCount: findings.filter((f) => f.severity === 'warning').length,
      findings,
      attrs: {
        Output: e.output,
        Duration: fmtMs(e.durMs),
        StartMs: String(e.startMs),
        EndMs: String(e.endMs),
        ShareOfCpu: sharePct,
        CommandHash: e.cmdHash || '-',
      },
      raw: e.raw,
    };
    rows.push(row);
    hotspots.push({ index: idx, name: e.output, scope: ext, selfSize: fmtMs(e.durMs), sharePct, risk });
    allFindings.push(...findings);
    idx += 1;
  }

  const parallelism = wallMs > 0 ? (sumMs / wallMs).toFixed(2) : '1.00';
  const statsEntries = [
    { name: 'ninja_log_version', value: version },
    { name: 'targets_recorded', value: String(entries.length) },
    { name: 'wall_clock_duration', value: fmtMs(wallMs) },
    { name: 'aggregate_cpu_time', value: fmtMs(sumMs) },
    { name: 'effective_parallelism', value: `${parallelism}x` },
  ];
  for (const st of statsEntries) {
    const row = {
      index: idx,
      line: 1,
      name: st.name,
      scope: fileName,
      kind: 'runtime',
      badge: 'NINJA',
      value: st.value,
      durationMs: 0,
      sharePct: '-',
      risk: 'ok',
      security: 'ok',
      errorCount: 0,
      warningCount: 0,
      findings: [],
      attrs: { Metric: st.name, Value: st.value },
      raw: JSON.stringify(st, null, 2),
    };
    rows.push(row);
    runtime.push({ index: idx, badge: 'NINJA', name: st.name, scope: fileName, value: st.value });
    idx += 1;
  }

  return {
    meta: {
      format: `Ninja Build Log (${version})`,
      duration: fmtMs(wallMs),
      totalMs: wallMs,
      eventCount: entries.length,
    },
    totalLines: lines.length,
    rows,
    hotspots,
    runtime,
    findings: allFindings,
    stats: {
      rowCount: rows.length,
      hotspotCount: hotspots.length,
      runtimeCount: runtime.length,
      findingErrors: allFindings.filter((f) => f.severity === 'error').length,
      findingWarnings: allFindings.filter((f) => f.severity === 'warning').length,
    },
  };
}

function parseClangNinja(input, fileName = 'trace.ftime-trace.json') {
  const text = Buffer.isBuffer(input) ? input.toString('utf8') : String(input || '');
  const trimmed = text.trim();
  if (!trimmed) throw new Error(`Empty Clang/Ninja trace file: ${fileName}`);

  if (trimmed.startsWith('# ninja log') || /\.ninja_log$/i.test(fileName)) {
    return parseNinjaLog(text, fileName);
  }

  let json;
  try {
    json = JSON.parse(trimmed);
  } catch (e) {
    if (trimmed.includes('\t')) return parseNinjaLog(text, fileName);
    throw new Error(`Could not parse ${fileName} as JSON or .ninja_log: ${e.message}`);
  }

  if (Array.isArray(json)) {
    if (json.length && json[0] && (json[0].command || json[0].arguments || json[0].directory)) {
      return parseCompileCommands(json, fileName);
    }
    return parseTimeTrace({ traceEvents: json }, fileName);
  }

  if (json && typeof json === 'object' && Array.isArray(json.traceEvents)) {
    return parseTimeTrace(json, fileName);
  }

  throw new Error(`Unsupported Clang/Ninja build trace structure in ${fileName}.`);
}

function buildAuditMarkdown(entries) {
  const lines = ['# Clang & Ninja Build Trace Audit', ''];
  let totalErrors = 0;
  let totalWarnings = 0;
  for (const e of entries) {
    totalErrors += e.parsed.stats.findingErrors;
    totalWarnings += e.parsed.stats.findingWarnings;
  }
  lines.push(`- **Files audited:** ${entries.length}`);
  lines.push(`- **Total errors:** ${totalErrors}`);
  lines.push(`- **Total warnings:** ${totalWarnings}`, '');

  for (const e of entries) {
    const p = e.parsed;
    lines.push(`## ${e.fileName}`, '');
    lines.push(`- **Format:** ${p.meta.format}`);
    lines.push(`- **Duration / Units:** ${p.meta.duration}`);
    lines.push(`- **Entries:** ${p.stats.hotspotCount} targets/events, ${p.stats.runtimeCount} metadata rows`);
    lines.push(`- **Findings:** ${p.stats.findingErrors} error(s), ${p.stats.findingWarnings} warning(s)`, '');
    if (p.hotspots.length) {
      lines.push('### Top Build Hotspots', '', '| Target / Phase | Scope | Cost | Share | Risk |', '| --- | --- | --- | --- | --- |');
      for (const h of p.hotspots.slice(0, 10)) {
        lines.push(`| ${h.name} | ${h.scope} | ${h.selfSize} | ${h.sharePct} | ${h.risk} |`);
      }
      lines.push('');
    }
    if (p.findings.length) {
      lines.push('### Findings', '');
      for (const f of p.findings) {
        lines.push(`- **[${f.severity.toUpperCase()}] \`${f.rule}\`** (${f.scope}): ${f.message}`);
      }
      lines.push('');
    }
  }
  return lines.join('\n');
}

function buildDiffMarkdown(leftName, left, rightName, right) {
  const lines = [
    '# Clang & Ninja Build Trace Diff',
    '',
    `- **Baseline:** ${leftName} (${left.meta.format}, ${left.meta.duration}, ${left.stats.findingErrors} errors / ${left.stats.findingWarnings} warnings)`,
    `- **Target:** ${rightName} (${right.meta.format}, ${right.meta.duration}, ${right.stats.findingErrors} errors / ${right.stats.findingWarnings} warnings)`,
    `- **Duration delta:** ${fmtMs((right.meta.totalMs || 0) - (left.meta.totalMs || 0))}`,
    '',
    '## Target / Event Changes',
    '',
    '| Name | Baseline | Target | Status |',
    '| --- | --- | --- | --- |',
  ];
  const lMap = new Map(left.hotspots.map((h) => [h.name, h]));
  const rMap = new Map(right.hotspots.map((h) => [h.name, h]));
  const allNames = Array.from(new Set([...lMap.keys(), ...rMap.keys()])).slice(0, 40);
  for (const n of allNames) {
    const a = lMap.get(n);
    const b = rMap.get(n);
    const status = !a ? 'added' : (!b ? 'removed' : (a.selfSize === b.selfSize ? 'unchanged' : 'changed'));
    lines.push(`| ${n} | ${a ? a.selfSize : '-'} | ${b ? b.selfSize : '-'} | ${status} |`);
  }
  return lines.join('\n');
}

function buildInventoryMarkdown(parsed, fileName) {
  const lines = [
    `# Clang & Ninja Trace Inventory: ${fileName}`,
    '',
    `- **Format:** ${parsed.meta.format}`,
    `- **Duration / Units:** ${parsed.meta.duration}`,
    `- **Errors / Warnings:** ${parsed.stats.findingErrors} / ${parsed.stats.findingWarnings}`,
    '',
    '| # | Badge | Name | Scope | Value | Risk | Status |',
    '| --- | --- | --- | --- | --- | --- | --- |',
  ];
  for (const r of parsed.rows) {
    lines.push(`| ${r.index} | ${r.badge} | ${r.name} | ${r.scope} | ${r.value} | ${r.risk} | ${r.security} |`);
  }
  return lines.join('\n');
}

function buildInventoryCsv(parsed) {
  const out = ['index,line,name,scope,kind,badge,value,risk,security'];
  for (const r of parsed.rows) {
    out.push([r.index, r.line, r.name, r.scope, r.kind, r.badge, r.value, r.risk, r.security].map(csvCell).join(','));
  }
  return out.join('\n') + '\n';
}

module.exports = {
  parseClangNinja,
  buildAuditMarkdown,
  buildDiffMarkdown,
  buildInventoryMarkdown,
  buildInventoryCsv,
};
