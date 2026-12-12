import { describe, expect, it } from "vitest";
import { auditInfraConfig } from "../src/auditor.js";
import { toCsv } from "../src/cli.js";

describe("Infra Security Auditor", () => {
  it("detects unallowed ports, weak SSH, weak TLS, and privileged containers", () => {
    const report = auditInfraConfig({
      targetName: "edge-gw-01",
      inboundPorts: [443, 3389, 5432],
      ssh: { permitRootLogin: true, passwordAuthentication: true },
      tls: { minVersion: "TLSv1.1" },
      containers: [{ name: "worker-1", privileged: true }]
    }, { allowedInboundPorts: [80, 443] });
    expect(report.compliant).toBe(false);
    const rules = report.findings.map((f) => f.ruleId);
    expect(rules).toContain("UNALLOWED_INBOUND_PORT");
    expect(rules).toContain("WEAK_SSH_CONFIG");
    expect(rules).toContain("WEAK_TLS_VERSION");
    expect(rules).toContain("PRIVILEGED_CONTAINER");
  });

  it("marks hardened baseline config as compliant and formats CSV cleanly", () => {
    const report = auditInfraConfig({
      targetName: "hardened-app-01",
      inboundPorts: [443],
      ssh: { permitRootLogin: false, passwordAuthentication: false },
      tls: { minVersion: "TLSv1.2" },
      containers: [{ name: "api-svc", privileged: false }]
    }, { allowedInboundPorts: [443] });
    expect(report.compliant).toBe(true);
    expect(report.findings).toHaveLength(0);
    const csv = toCsv([{ ruleId: "WEAK_TLS_VERSION", severity: "high", resource: "tls.minVersion", message: "Legacy TLS", remediation: "Use TLSv1.2+" }]);
    expect(csv).toContain("WEAK_TLS_VERSION");
  });

  it("handles minimal config and throws on invalid input", () => {
    const minimal = auditInfraConfig({});
    expect(minimal.targetName).toBe("unnamed-target");
    expect(minimal.compliant).toBe(true);
    expect(() => auditInfraConfig(null)).toThrow("Infra config must be an object");
  });
});
