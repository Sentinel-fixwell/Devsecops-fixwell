package container.sbom_present

import lib.sarif
import lib.enforcement

# Require SBOM attestation for container images
violations := violation {
  some scanner
  scanner := input.scans[_]
  scanner.runs[_].tool.driver.name == "SBOM"
  finding := sarif.findings(scanner)
  sarif.rule_id(finding) == "SBOM_MISSING"
  violation := {
    "rule_id": "SBOM_MISSING",
    "severity": "HIGH",
    "message": "Container image missing SBOM attestation",
    "path": sarif.location(finding).path,
    "start_line": sarif.location(finding).start_line,
    "end_line": sarif.location(finding).end_line,
    "annotation_level": "failure",
    "enforced": true
  }
}

# Check for SBOM in scan results
violations := violation {
  some scanner
  scanner := input.scans[_]
  scanner.runs[_].tool.driver.name == "Syft"
  finding := sarif.findings(scanner)
  sarif.severity(finding) != "NOTE"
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