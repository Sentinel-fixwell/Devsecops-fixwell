package terraform.naming_standards

import lib.sarif

# Enforce naming conventions for Terraform resources
violations := violation {
  some scanner
  scanner := input.scans[_]
  scanner.runs[_].tool.driver.name == "Checkov"
  finding := sarif.findings(scanner)
  # Check for naming convention violations
  startswith(sarif.rule_id(finding), "CKV_TF_")
  contains(sarif.message(finding), "naming")
  violation := {
    "rule_id": "NAMING_CONVENTION",
    "severity": "MEDIUM",
    "message": sarif.message(finding),
    "path": sarif.location(finding).path,
    "start_line": sarif.location(finding).start_line,
    "end_line": sarif.location(finding).end_line,
    "annotation_level": "warning",
    "enforced": false
  }
}

# Specific: resource names should use snake_case
violations := violation {
  some scanner
  scanner := input.scans[_]
  scanner.runs[_].tool.driver.name == "Checkov"
  finding := sarif.findings(scanner)
  sarif.rule_id(finding) == "CKV_TF_2"  # Example: naming convention
  violation := {
    "rule_id": "NAMING_SNAKE_CASE",
    "severity": "MEDIUM",
    "message": "Resource names must use snake_case",
    "path": sarif.location(finding).path,
    "start_line": sarif.location(finding).start_line,
    "end_line": sarif.location(finding).end_line,
    "annotation_level": "warning",
    "enforced": false
  }
}