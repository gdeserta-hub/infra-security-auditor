const fs = require("fs");
const path = require("path");
const { auditInfraConfig } = require("./auditor");

function toCsv(findings) {
  const headers = ["ruleId", "severity", "resource", "message", "remediation"];
  const q = String.fromCharCode(34);
  const escape = (v) => q + String(v ?? "").split(q).join(q + q) + q;
  const rows = findings.map((f) => headers.map((h) => escape(f[h])).join(","));
  return [headers.join(","), ...rows].join("\n") + "\n";
}

function runCli(argv = process.argv.slice(2)) {
  const inputArg = argv.find((a) => a.startsWith("--input="));
  const outArg = argv.find((a) => a.startsWith("--out="));
  const formatArg = argv.find((a) => a.startsWith("--format="));
  const inputPath = inputArg ? inputArg.split("=")[1] : path.join(__dirname, "../data/sample-infra-config.json");
  const format = formatArg ? formatArg.split("=")[1] : "json";
  const raw = JSON.parse(fs.readFileSync(inputPath, "utf8"));
  const report = auditInfraConfig(raw);
  console.log("Target: " + report.targetName + " | Compliant: " + report.compliant + " | Findings: " + report.totalFindings);
  for (const f of report.findings) {
    console.log("[" + f.severity.toUpperCase() + "] " + f.ruleId + " (" + f.resource + ") - " + f.message);
  }
  if (outArg) {
    const outPath = outArg.split("=")[1];
    const content = format === "csv" ? toCsv(report.findings) : JSON.stringify(report, null, 2) + "\n";
    fs.writeFileSync(outPath, content);
    console.log("Exported " + format.toUpperCase() + " report to " + outPath);
  }
  return report;
}

if (require.main === module) { runCli(); }

module.exports = { runCli, toCsv };
