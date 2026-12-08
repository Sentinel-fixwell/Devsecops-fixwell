package terraform.drift_detection

import lib.sarif

# Detect Terraform drift from plan output
# This requires Terraform plan JSON output
violations := violation {
  some scanner
  scanner := input.scans[_]
  scanner.runs[_].tool.driver.name == "Terraform"
  finding := sarif.findings(scanner)
  sarif.rule_id(finding) == "TF_DRIFT_DETECTED"
  violation := {
    "rule_id": "TF_DRIFT_DETECTED",
    "severity": "HIGH",
    "message": "Terraform drift detected: planned changes differ from state",
    "path": sarif.location(finding).path,
    "start_line": sarif.location(finding).start_line,
    "end_line": sarif.location(finding).end_line,
    "annotation_level": "failure",
    "enforced": true
  }
}

# Also check for resource recreation warnings
violations := violation {
  some scanner
  scanner := input.scans[_]
  scanner.runs[_].tool.driver.name == "Checkov"
  finding := sarif.findings(scanner)
  sarif.rule_id(finding) == "CKV_TF_1"  # Example: resource recreation
  violation := {
    "rule_id": "TF_RESOURCE_RECREATION",
    "severity": "HIGH",
    "message": sarif.message(finding),
    "path": sarif.location(finding).path,
    "start_line": sarif.location(finding).start_line,
    "end_line": sarif.location(finding).end_line,
    "annotation_level": "warning",
    "enforced": false
  }
}