package sast.critical_sast

import lib.sarif
import lib.enforcement

# Deny CRITICAL SAST findings (Semgrep/CodeQL) - all enforcement levels
violations := violation {
  some scanner
  scanner := input.scans[_]
  scanner.runs[_].tool.driver.name in ["Semgrep", "CodeQL"]
  finding := sarif.findings(scanner)
  sarif.severity(finding) == "CRITICAL"
  violation := {
    "rule_id": sarif.rule_id(finding),
    "severity": "CRITICAL",
    "message": sarif.message(finding),
    "path": sarif.location(finding).path,
    "start_line": sarif.location(finding).start_line,
    "end_line": sarif.location(finding).end_line,
    "annotation_level": "failure",
    "enforced": true
  }
}