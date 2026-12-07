package policy.secrets
import rego.v1

require_secrets_scan[msg] {
  # Require secrets scanning for any change
  input.scanner == "gitleaks"

  # Should NEVER have findings in develop branches
  input.enforcement_level != "warn"

  # If we have findings, they must be legitimate business secrets
  finding := input.violations[_]
  finding.level != "pass"

  msg := "Secrets found in repository - must be legitimate business secrets only"
}
