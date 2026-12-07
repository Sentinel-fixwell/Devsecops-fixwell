package terraform.deny_high_main

import lib.sarif
import lib.enforcement
import lib.github

# Deny HIGH Checkov findings on main branch (enforce-critical)
violations := violation {
  some scanner
  scanner := input.scans[_]
  scanner.runs[_].tool.driver.name == "Checkov"
  finding := sarif.findings(scanner)
  sarif.severity(finding) == "HIGH"
  lib.github.is_protected_branch
  lib.enforcement.should_fail("HIGH")
  violation := {
    "rule_id": sarif.rule_id(finding),
    "severity": "HIGH",
    "message": sarif.message(finding),
    "path": sarif.location(finding).path,
    "start_line": sarif.location(finding).start_line,
    "end_line": sarif.location(finding).end_line,
    "annotation_level": "failure",
    "enforced": true
  }
}