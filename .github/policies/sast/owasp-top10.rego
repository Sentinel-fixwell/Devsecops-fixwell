package sast.owasp_top10

import lib.sarif
import lib.enforcement

# Map SAST findings to OWASP Top 10 categories
owasp_categories := {
  "A01": "Broken Access Control",
  "A02": "Cryptographic Failures",
  "A03": "Injection",
  "A04": "Insecure Design",
  "A05": "Security Misconfiguration",
  "A06": "Vulnerable and Outdated Components",
  "A07": "Identification and Authentication Failures",
  "A08": "Software and Data Integrity Failures",
  "A09": "Security Logging and Monitoring Failures",
  "A10": "Server-Side Request Forgery"
}

# Map findings to OWASP categories
violations := violation {
  some scanner
  scanner := input.scans[_]
  scanner.runs[_].tool.driver.name in ["Semgrep", "CodeQL"]
  finding := sarif.findings(scanner)
  
  # Extract OWASP category from rule ID or tags
  rule_id := sarif.rule_id(finding)
  owasp_id := ""
  
  # Try to extract OWASP ID from rule
  owasp_id := extract_owasp_id(rule_id)
  
  violation := {
    "rule_id": sarif.rule_id(finding),
    "severity": sarif.severity(finding),
    "message": sprintf("%s: %s", [owasp_categories[owasp_id], sarif.message(finding)]),
    "path": sarif.location(finding).path,
    "start_line": sarif.location(finding).start_line,
    "end_line": sarif.location(finding).end_line,
    "annotation_level": lib.enforcement.annotation_level(sarif.severity(finding)),
    "enforced": lib.enforcement.should_fail(sarif.severity(finding)),
    "owasp_category": owasp_id
  }
}

# Helper to extract OWASP ID from rule
extract_owasp_id(rule_id) := owasp_id {
  # Check if rule_id contains OWASP pattern
  contains(rule_id, "OWASP")
  parts := split(rule_id, "_")
  # Find part starting with A followed by number
  some part := parts[_]
  startswith(part, "A")
  owasp_id := part
}

extract_owasp_id(rule_id) := "" {
  not extract_owasp_id_with_pattern(rule_id)
}

extract_owasp_id_with_pattern(rule_id) {
  contains(rule_id, "OWASP")
}