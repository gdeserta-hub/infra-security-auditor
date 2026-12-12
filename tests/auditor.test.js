import { describe, expect, it } from "vitest";
import { auditInfraConfig } from "../src/auditor.js";
import { toCsv } from "../src/cli.js";

describe("Infra Security Auditor", () => {
  it("detects unallowed ports, weak SSH, weak TLS, and privileged containers", () => {
    const report = auditInfraConfig({
      targetName: "test-node",
      inboundPorts: [443, 3389],
      ssh: { permitRootLogin: true, passwordAuthentication: false },
      tls: { minVersion: "TLSv1.0" },
      containers: [{ name: "worker", privileged: true }]
    });
    expect(report.compliant).toBe(false);
    const ruleIds = report.findings.map((f) => f.ruleId);
    expect(ruleIds).toContain("UNALLOWED_INBOUND_PORT");
    expect(ruleIds).toContain("WEAK_SSH_CONFIG");
    expect(ruleIds).toContain("WEAK_TLS_VERSION");
    expect(ruleIds).toContain("PRIVILEGED_CONTAINER");
  });

  it("marks hardened baseline config as compliant and formats CSV cleanly", () => {
    const clean = auditInfraConfig({
      targetName: "hardened-node",
      inboundPorts: [22, 443],
      ssh: { permitRootLogin: false, passwordAuthentication: false },
      tls: { minVersion: "TLSv1.3" },
      containers: [{ name: "api", privileged: false }]
    });
    expect(clean.compliant).toBe(true);
    expect(clean.totalFindings).toBe(0);

    const csv = toCsv([{ ruleId: "WEAK_TLS_VERSION", severity: "high", resource: "tls.minVersion", message: "Legacy TLS", remediation: "Use TLSv1.3" }]);
    expect(csv).toContain("WEAK_TLS_VERSION");
  });
});
