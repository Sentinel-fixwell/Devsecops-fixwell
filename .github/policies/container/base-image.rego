package container.base_image

import lib.sarif
import lib.enforcement

# Enforce approved base images
violations := violation {
  some scanner
  scanner := input.scans[_]
  scanner.runs[_].tool.driver.name == "Trivy"
  finding := sarif.findings(scanner)
  # Check for unapproved base image
  contains(sarif.message(finding), "base image")
  violation := {
    "rule_id": "BASE_IMAGE_UNAPPROVED",
    "severity": "HIGH",
    "message": sarif.message(finding),
    "path": sarif.location(finding).path,
    "start_line": sarif.location(finding).start_line,
    "end_line": sarif.location(finding).end_line,
    "annotation_level": "failure",
    "enforced": true
  }
}

# Check Dockerfile FROM statements against approved list
violations := violation {
  some scanner
  scanner := input.scans[_]
  scanner.runs[_].tool.driver.name == "Trivy"
  finding := sarif.findings(scanner)
  sarif.rule_id(finding) == "DKV_001"  # Example: base image not approved
  violation := {
    "rule_id": "BASE_IMAGE_UNAPPROVED",
    "severity": "HIGH",
    "message": sarif.message(finding),
    "path": sarif.location(finding).path,
    "start_line": sarif.location(finding).start_line,
    "end_line": sarif.location(finding).end_line,
    "annotation_level": "failure",
    "enforced": true
  }
}