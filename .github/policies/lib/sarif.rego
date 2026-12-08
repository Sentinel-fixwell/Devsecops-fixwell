package lib.sarif

# SARIF parsing helpers

# Extract all findings from SARIF scan
findings(scan) {
  result := scan.runs[_].results[_]
  result
}

# Empty results fallback
findings(scan) {
  count(scan.runs[_].results) == 0
  result := {"ruleId": "", "level": "note", "message": {"text": ""}, "locations": [{"physicalLocation": {"artifactLocation": {"uri": ""}, "region": {"startLine": 1, "endLine": 1}}}]}
  result
}

# Get finding severity
severity(finding) {
  level := finding.level
  severity := "MEDIUM"
  level == "error"; severity := "HIGH"
  level == "warning"; severity := "MEDIUM"
  level == "note"; severity := "LOW"
  severity
}

# Get finding rule ID
rule_id(finding) {
  finding.ruleId
}

# Get finding message
message(finding) {
  finding.message.text
}

# Get finding location
location(finding) {
  loc := finding.locations[_]
  physical := loc.physicalLocation
  artifact := physical.artifactLocation
  region := physical.region
  result := {
    "path": artifact.uri,
    "start_line": region.startLine,
    "end_line": region.endLine,
    "start_column": region.startColumn,
    "end_column": region.endColumn
  }
  result
}

# Filter findings by severity
findings_by_severity(scan, target_severity) {
  finding := findings(scan)
  severity(finding) == target_severity
}

# Count findings by severity
count_by_severity(scan) {
  result := {
    "CRITICAL": count(findings_by_severity(scan, "CRITICAL")),
    "HIGH": count(findings_by_severity(scan, "HIGH")),
    "MEDIUM": count(findings_by_severity(scan, "MEDIUM")),
    "LOW": count(findings_by_severity(scan, "LOW")),
    "INFO": count(findings_by_severity(scan, "INFO"))
  }
  result
}
