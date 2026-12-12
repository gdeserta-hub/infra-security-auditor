# Infra Security Auditor

Baseline infrastructure and service configuration security auditor with risk findings, remediation guidance, and JSON/CSV report export.

## Rules Checked
- **UNALLOWED_INBOUND_PORT:** Flags inbound ports outside the approved baseline allowlist.
- **WEAK_SSH_CONFIG:** Flags root SSH login or password authentication.
- **WEAK_TLS_VERSION:** Flags legacy TLS versions prior to TLSv1.2.
- **PRIVILEGED_CONTAINER:** Flags containers running in privileged mode.

## CLI Usage & Report Export
```bash
npm test
npm run audit
node src/cli.js --input=data/sample-infra-config.json --format=csv --out=/tmp/infra-findings.csv
```
