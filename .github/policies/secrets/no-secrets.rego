package secrets.no_secrets

import lib.sarif
import lib.enforcement

# Enforce secret scanning - any secret finding is a violation
violations := violation {
  some scanner
  scanner := input.scans[_]
  scanner.runs[_].tool.driver.name in ["Gitleaks", "TruffleHog"]
  finding := sarif.findings(scanner)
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