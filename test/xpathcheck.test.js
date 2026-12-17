import test from "node:test";
import assert from "node:assert/strict";
import {
  auditText,
  countBySeverity,
  scoreOf,
  formatReport,
  ruleSummary,
} from "../src/index.js";

const ids = (text) => auditText(text).findings.map((f) => f.rule).sort();
const hit = (text, id) => ids(text).filter((r) => r === id).length;

const clean = () => `const rows = tree.xpath("//item[@id='1']");`;

test("a literal XPath expression produces no findings", () => {
  const report = auditText(clean());
  assert.equal(report.findings.length, 0, JSON.stringify(report.findings));
  assert.equal(report.score, 100);
  assert.equal(report.pass, true);
});

test("Z001 flags concatenated predicates", () => {
  assert.equal(hit(`const q = "//user[username='" + user + "']";`, "Z001"), 1);
  assert.equal(hit(clean(), "Z001"), 0);
});

test("Z002 flags f-string expressions", () => {
  assert.equal(hit(`q = f"//user[username='{user}']"`, "Z002"), 1);
  assert.equal(hit(clean(), "Z002"), 0);
});

test("Z003 flags raw request expressions", () => {
  assert.equal(hit(`driver.find_elements(By.XPATH, request.args.get("xpath"))`, "Z003"), 1);
  assert.equal(hit(clean(), "Z003"), 0);
});

test("Z004 flags .format() expressions", () => {
  assert.equal(hit(`q = "//book[@id='{}']".format(book_id)`, "Z004"), 1);
  assert.equal(hit(clean(), "Z004"), 0);
});

test("Z005 flags % formatting", () => {
  assert.equal(hit(`q = "//user[username='%s']" % name`, "Z005"), 1);
  assert.equal(hit(clean(), "Z005"), 0);
});

test("Z006 flags dynamic .xpath() calls", () => {
  assert.equal(hit(`rows = tree.xpath(expr)`, "Z006"), 1);
  assert.equal(hit(clean(), "Z006"), 0);
});

test("Z007 flags boolean probe payloads", () => {
  assert.equal(hit(`const payload = "' or '1'='1";`, "Z007"), 1);
  assert.equal(hit(clean(), "Z007"), 0);
});

test("Z008 flags self-declared examples", () => {
  assert.equal(hit(`// EXAMPLE ONLY - DO NOT USE`, "Z008"), 1);
  assert.equal(hit(clean(), "Z008"), 0);
});

test("commented lines stay silent", () => {
  assert.equal(hit(`# q = f"//user[username='{user}']"`, "Z002"), 0);
  assert.equal(hit(`// const q = "//user[username='" + user + "']";`, "Z001"), 0);
});

test("one file can raise several findings", () => {
  const bad = `const q = "//user[username='" + user + "']";\nrows = tree.xpath(expr)\n// EXAMPLE ONLY - DO NOT USE`;
  const report = auditText(bad);
  const rules = report.findings.map((f) => f.rule).sort();
  assert.ok(rules.includes("Z001"));
  assert.ok(rules.includes("Z006"));
  assert.ok(rules.includes("Z008"));
  assert.equal(report.pass, false);
});

test("scoring and counts follow severity weights", () => {
  assert.equal(scoreOf([]), 100);
  assert.equal(scoreOf([{ severity: "high" }]), 90);
  assert.deepEqual(countBySeverity([{ severity: "medium" }, { severity: "low" }]), { high: 0, medium: 1, low: 1 });
});

test("formatReport names the rule and the fix", () => {
  const text = formatReport(auditText(`const q = "//user[username='" + user + "']";`));
  assert.match(text, /Z001/);
  assert.match(text, /fix:/);
});

test("ruleSummary lists eight rules in order", () => {
  const rules = ruleSummary();
  assert.equal(rules.length, 8);
  assert.deepEqual(rules.map((r) => r.id), ["Z001", "Z002", "Z003", "Z004", "Z005", "Z006", "Z007", "Z008"]);
});

test("invalid input throws", () => {
  assert.throws(() => auditText(42), TypeError);
  assert.throws(() => auditText(null), TypeError);
});
