function auditInfraConfig(config, policy = {}) {
  if (!config || typeof config !== "object") {
    throw new Error("Infra config must be an object");
  }
  const allowedPorts = new Set(policy.allowedInboundPorts || [22, 80, 443]);
  const findings = [];

  const inboundPorts = Array.isArray(config.inboundPorts) ? config.inboundPorts : [];
  for (const port of inboundPorts) {
    if (!allowedPorts.has(port)) {
      findings.push({
        ruleId: "UNALLOWED_INBOUND_PORT",
        severity: port === 23 || port === 3389 || port === 5432 || port === 3306 ? "high" : "medium",
        resource: "port:" + port,
        message: "Inbound port " + port + " is not in approved baseline allowlist",
        remediation: "Restrict or close inbound port " + port + " via firewall/security group rules."
      });
    }
  }

  const ssh = config.ssh || {};
  if (ssh.permitRootLogin === true) {
    findings.push({
      ruleId: "WEAK_SSH_CONFIG",
      severity: "high",
      resource: "ssh.permitRootLogin",
      message: "Direct SSH root login is enabled",
      remediation: "Set PermitRootLogin no in sshd_config and use non-root sudo accounts."
    });
  }
  if (ssh.passwordAuthentication === true) {
    findings.push({
      ruleId: "WEAK_SSH_CONFIG",
      severity: "medium",
      resource: "ssh.passwordAuthentication",
      message: "SSH password authentication is enabled",
      remediation: "Enforce SSH key-based authentication and disable password login where appropriate."
    });
  }

  const tlsVersion = String((config.tls && config.tls.minVersion) || "");
  if (tlsVersion === "TLSv1" || tlsVersion === "TLSv1.0" || tlsVersion === "TLSv1.1") {
    findings.push({
      ruleId: "WEAK_TLS_VERSION",
      severity: "high",
      resource: "tls.minVersion",
      message: "Minimum TLS version is configured to legacy " + tlsVersion,
      remediation: "Upgrade minimum TLS version to TLSv1.2 or TLSv1.3."
    });
  }

  const containers = Array.isArray(config.containers) ? config.containers : [];
  for (const c of containers) {
    if (c && c.privileged === true) {
      findings.push({
        ruleId: "PRIVILEGED_CONTAINER",
        severity: "high",
        resource: "container:" + (c.name || "unnamed"),
        message: "Container runs in privileged mode",
        remediation: "Disable privileged mode and grant only required Linux capabilities."
      });
    }
  }

  return {
    targetName: config.targetName || "unnamed-target",
    totalFindings: findings.length,
    compliant: findings.length === 0,
    findings
  };
}

module.exports = { auditInfraConfig };
