// Audit XPath query code text — handlers, scrapers, XML clients — for the
// shapes behind XPath injection: concatenated predicates, f-string and
// .format/% expressions, raw request values passed as XPath, lxml .xpath()
// calls with dynamic expressions, and boolean probe payloads.
//
// It reads text with line-scoped regexes — no XML is parsed, no query is
// evaluated, nothing is executed. A comment marker or an exempt tag
// suppresses the finding. The README says so plainly: a clean report means
// "no obvious XPath injection shape", not "queries are safe".
//

const WEIGHT = { high: 10, medium: 5, low: 2 };

const commentLine = (line) => /^\s*(#|\/\/|\/\*|\*)/.test(line) || /xpathcheck:ignore|intentional|exempt/i.test(line);
const XP = /xpath|selectNodes|selectSingleNode|document\.evaluate|\/\/[\w-]+\s*\[|\[@[\w-]+\s*=/i;
const REQUEST = /\breq\b|\brequest\b|request\.args|request\.form|params\b|query\b|user_input|input\b/i;

const hitsWith = (text, ...tests) => {
  const hits = [];
  text.split(/\r?\n/).forEach((line, i) => {
    try {
      if (!commentLine(line) && tests.every((t) => t.test(line))) hits.push(i + 1);
    } catch { /* ignore */ }
  });
  return hits;
};

export const RULES = [
  {
    id: "Z001",
    severity: "high",
    title: "XPath predicate built by concatenation",
    test(ctx) {
      const hits = hitsWith(ctx.text, XP, /["']\s*\+|\+\s*["']/);
      return hits.length ? `line(s) ${hits.slice(0, 6).join(", ")}` : null;
    },
    fix: "Use XPath variables ($name bound by the API) or escape quotes; a + joins caller text into the predicate grammar.",
  },
  {
    id: "Z002",
    severity: "high",
    title: "XPath built with an f-string template",
    test(ctx) {
      const hits = hitsWith(ctx.text, XP, /\bf["'][^\n]*\{[^}]+\}/);
      return hits.length ? `line(s) ${hits.slice(0, 6).join(", ")}` : null;
    },
    fix: "Bind values as XPath variables or escape them; an f-string embeds raw input inside the expression.",
  },
  {
    id: "Z003",
    severity: "high",
    title: "Raw request value passed as XPath",
    test(ctx) {
      const hits = hitsWith(ctx.text, XP, REQUEST);
      return hits.length ? `line(s) ${hits.slice(0, 6).join(", ")}` : null;
    },
    fix: "Never pass request values as the XPath expression; read a named field, escape it or bind it as a variable, and build a fixed expression.",
  },
  {
    id: "Z004",
    severity: "medium",
    title: "XPath built with .format()",
    test(ctx) {
      const hits = hitsWith(ctx.text, XP, /\.format\s*\(/);
      return hits.length ? `line(s) ${hits.slice(0, 6).join(", ")}` : null;
    },
    fix: "Escape substituted values or use variables; .format splices raw input between the quotes of a predicate.",
  },
  {
    id: "Z005",
    severity: "medium",
    title: "XPath built with % formatting",
    test(ctx) {
      const hits = hitsWith(ctx.text, XP, /["']\s*%\s*[\w(]/);
      return hits.length ? `line(s) ${hits.slice(0, 6).join(", ")}` : null;
    },
    fix: "Use an escaped value or bound XPath variable; %-formatting concatenates input into query syntax.",
  },
  {
    id: "Z006",
    severity: "medium",
    title: "lxml .xpath() called with a dynamic expression",
    test(ctx) {
      const hits = hitsWith(ctx.text, /\.xpath\s*\(/, /\.xpath\s*\(\s*[^"'\s)]/);
      return hits.length ? `line(s) ${hits.slice(0, 6).join(", ")}` : null;
    },
    fix: "Call xpath() with a fixed expression and pass values through keyword XPath variables; a dynamic argument accepts new operators.",
  },
  {
    id: "Z007",
    severity: "low",
    title: "Boolean probe payload in file",
    test(ctx) {
      const hits = hitsWith(ctx.text, /'?\s*or\s+'?1'?\s*=\s*'?1/i);
      return hits.length ? `line(s) ${hits.slice(0, 6).join(", ")}` : null;
    },
    fix: "Remove probe payloads before shipping; ' or '1'='1 is the quickest detector an attacker can send.",
  },
  {
    id: "Z008",
    severity: "low",
    title: "Example marker suggests fixture, not live queries",
    test(ctx) {
      if (/EXAMPLE ONLY|FOR EXAMPLE|FAKE|TEST ONLY|DO NOT USE|SAMPLE (XPATH|QUERY)/i.test(ctx.text)) return "file declares itself an example";
      return null;
    },
    fix: "Confirm before ignoring: examples copy-pasted into services keep live-looking holes that tests never exercise.",
  },
];

export function auditText(text, options = {}) {
  if (typeof text !== "string") throw new TypeError("text must be a string");
  const ctx = { text, files: options.files || null };
  void ctx.files;
  const findings = [];
  for (const rule of RULES) {
    let message = null;
    try {
      message = rule.test(ctx);
    } catch {
      message = null;
    }
    if (message) findings.push({ rule: rule.id, severity: rule.severity, title: rule.title, message, fix: rule.fix });
  }
  return {
    schema: "xpathcheck/report/v1",
    lines: text.split(/\r?\n/).length,
    findings,
    counts: countBySeverity(findings),
    score: scoreOf(findings),
    pass: findings.every((f) => f.severity !== "high"),
  };
}

export function countBySeverity(findings) {
  const counts = { high: 0, medium: 0, low: 0 };
  for (const f of findings) counts[f.severity] = (counts[f.severity] ?? 0) + 1;
  return counts;
}

export function scoreOf(findings) {
  const penalty = findings.reduce((sum, f) => sum + (WEIGHT[f.severity] ?? 0), 0);
  return Math.max(0, 100 - penalty);
}

export function formatReport(report) {
  const lines = [
    `xpathcheck ${report.schema} lines=${report.lines}`,
    `score=${report.score} high=${report.counts.high} medium=${report.counts.medium} low=${report.counts.low} pass=${report.pass}`,
  ];
  for (const f of report.findings) {
    lines.push(`${f.severity.toUpperCase()} ${f.rule} ${f.title}`);
    lines.push(`  why: ${f.message}`);
    lines.push(`  fix: ${f.fix}`);
  }
  if (report.findings.length === 0) lines.push("no findings");
  return lines.join("\n");
}

export function ruleSummary() {
  return RULES.map((r) => ({ id: r.id, severity: r.severity, title: r.title }));
}
