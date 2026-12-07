package lib.enforcement

# Input: enforcement-level from workflow (warn, enforce-critical, enforce-full)
# Output: should_fail(severity) - boolean

should_fail(severity) {
  input.enforcement_level == "enforce-full"
  severity_in(severity, ["HIGH", "CRITICAL"])
}

should_fail(severity) {
  input.enforcement_level == "enforce-critical"
  severity_in(severity, ["CRITICAL"])
}

should_fail(severity) {
  input.enforcement_level == "warn"
  false  # Never fail in warn mode
}

# Helper: severity_in checks if severity is in allowed list
severity_in(sev, allowed) {
  allowed[_] == sev
}

# Annotation level mapping
annotation_level(severity) {
  sev := severity
  level := "notice"
  sev == "HIGH"; level := "warning"
  sev == "CRITICAL"; level := "failure"
  level
}

# Check if finding matches severity threshold for enforcement
should_enforce(severity) {
  should_fail(severity)
}

should_not_enforce(severity) {
  not should_fail(severity)
}