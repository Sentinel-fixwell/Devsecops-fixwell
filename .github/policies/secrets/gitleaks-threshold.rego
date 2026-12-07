package secrets.gitleaks_threshold

import lib.sarif
import lib.enforcement

# Threshold for Gitleaks findings - allow up to 5 LOW/INFO in warn mode
violations := violation {
  some scanner
  scanner := input.scans[_]
  scanner.runs[_].tool.driver.name == "Gitleaks"
  finding := sarif.findings(scanner)
  sarif.severity(finding) == "LOW"
  lib.enforcement.should_fail("LOW")
  violation := {
    "rule_id": sarif.rule_id(finding),
    "severity": "LOW",
    "message": sarif.message(finding),
    "path": sarif.location(finding).path,
    "start_line": sarif.location(finding).start_line,
    "end_line": sarif.location(finding).end_line,
    "annotation_level": "failure",
    "enforced": true
  }
}

# Count total Gitleaks findings
gitleaks_count := count {
  some scanner
  scanner := input.scans[_]
  scanner.runs[_].tool.driver.name == "Gitleaks"
  finding := sarif.findings(scanner)
  count := count([finding])
}

# Fail if too many Gitleaks findings in enforce-full
violations := violation {
  gitleaks_count > 10
  lib.enforcement.should_fail("MEDIUM")
  violation := {
    "rule_id": "GITLEAKS_THRESHOLD_EXCEEDED",
    "severity": "HIGH",
    "message": sprintf("Gitleaks findings exceed threshold: %d > 10", [gitleaks_count]),
    "path": ".",
    "start_line": 1,
    "end_line": 1,
    "annotation_level": "failure",
    "enforced": true
  }
}