package container.cosign_verify

import lib.sarif
import lib.enforcement

# Verify cosign signatures on container images
violations := violation {
  some scanner
  scanner := input.scans[_]
  scanner.runs[_].tool.driver.name == "Cosign"
  finding := sarif.findings(scanner)
  sarif.severity(finding) != "NOTE"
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

# Missing signature
violations := violation {
  some scanner
  scanner := input.scans[_]
  scanner.runs[_].tool.driver.name == "Cosign"
  finding := sarif.findings(scanner)
  sarif.rule_id(finding) == "COSIGN_NO_SIGNATURE"
  violation := {
    "rule_id": "COSIGN_NO_SIGNATURE",
    "severity": "CRITICAL",
    "message": "Container image missing cosign signature",
    "path": sarif.location(finding).path,
    "start_line": sarif.location(finding).start_line,
    "end_line": sarif.location(finding).end_line,
    "annotation_level": "failure",
    "enforced": true
  }
}