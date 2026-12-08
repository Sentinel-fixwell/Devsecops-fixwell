package policy

import lib.enforcement
import lib.sarif
import lib.github

# Main evaluation - called by policy-gate workflow

# Extract all violations from all scans
# Handle empty scans array gracefully
violations := violation {
  some scanner
  scanner := input.scans[_]
  violation := sarif_findings(scanner, input.enforcement_level)
}

violations := [] {
  not any_scan
}

any_scan {
  some scanner
  scanner := input.scans[_]
}

# SARIF findings with enforcement context
sarif_findings(scan, enforcement_level) := violation {
  some finding
  finding := sarif.findings(scan)
  severity := sarif.severity(finding)

  violation := {
    "rule_id": sarif.rule_id(finding),
    "severity": severity,
    "message": sarif.message(finding),
    "path": sarif.location(finding).path,
    "start_line": sarif.location(finding).start_line,
    "end_line": sarif.location(finding).end_line,
    "annotation_level": lib.enforcement.annotation_level(severity),
    "enforced": lib.enforcement.should_fail(severity)
  }
}

# Result determination
result := "pass" {
  count(violations) == 0
}

result := "warn" {
  some v in violations
  v.annotation_level == "notice"
  not any_fail(violations)
}

result := "fail" {
  any_fail(violations)
}

any_fail(violations) {
  some v in violations
  v.annotation_level == "failure"
}

# PR annotations for GitHub
annotations := annotation {
  some v in violations
  annotation := {
    "path": v.path,
    "start_line": v.start_line,
    "end_line": v.end_line,
    "annotation_level": v.annotation_level,
    "message": v.message,
    "title": v.rule_id
  }
}

annotations := [] {
  count(violations) == 0
}
