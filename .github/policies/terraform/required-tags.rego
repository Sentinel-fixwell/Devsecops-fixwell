package terraform.required_tags

import lib.sarif

# Enforce required tags on Terraform resources
violations := violation {
  some scanner
  scanner := input.scans[_]
  scanner.runs[_].tool.driver.name == "Checkov"
  finding := sarif.findings(scanner)
  # Check for missing required tags
  contains(sarif.message(finding), "tag")
  contains(sarif.message(finding), "required")
  violation := {
    "rule_id": "REQUIRED_TAGS",
    "severity": "HIGH",
    "message": sarif.message(finding),
    "path": sarif.location(finding).path,
    "start_line": sarif.location(finding).start_line,
    "end_line": sarif.location(finding).end_line,
    "annotation_level": "failure",
    "enforced": true
  }
}

# Specific required tags
required_tags := ["Environment", "Owner", "Project", "CostCenter"]

violations := violation {
  some scanner
  scanner := input.scans[_]
  scanner.runs[_].tool.driver.name == "Checkov"
  finding := sarif.findings(scanner)
  sarif.rule_id(finding) == "CKV_TF_3"  # Missing tags
  violation := {
    "rule_id": "REQUIRED_TAGS_MISSING",
    "severity": "HIGH",
    "message": sprintf("Missing required tags: %v", [required_tags]),
    "path": sarif.location(finding).path,
    "start_line": sarif.location(finding).start_line,
    "end_line": sarif.location(finding).end_line,
    "annotation_level": "failure",
    "enforced": true
  }
}