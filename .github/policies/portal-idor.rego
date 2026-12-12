package portal.idor

import lib.sarif
import lib.enforcement
import lib.github

# Portal IDOR (Insecure Direct Object Reference) controls
# Detects potential IDOR vulnerabilities in code

# Check for missing authorization checks in portal endpoints
violations := violation {
  some scanner
  scanner := input.scans[_]
  scanner.runs[_].tool.driver.name in ["Semgrep", "CodeQL"]
  finding := sarif.findings(scanner)
  
  # Check for IDOR patterns
  rule_id := sarif.rule_id(finding)
  message := sarif.message(finding)
  
  # Common IDOR patterns
  idor_patterns := [
    "IDOR",
    "insecure_direct_object_reference",
    "BOLA",
    "broken_object_level_authorization",
    "missing_authorization",
    "authorization_bypass"
  ]
  
  some pattern := idor_patterns[_]
  contains(lower(rule_id), pattern)
  contains(lower(message), pattern)
  
  violation := {
    "rule_id": "PORTAL_IDOR",
    "severity": "CRITICAL",
    "message": sprintf("Potential IDOR vulnerability: %s", [message]),
    "path": sarif.location(finding).path,
    "start_line": sarif.location(finding).start_line,
    "end_line": sarif.location(finding).end_line,
    "annotation_level": "failure",
    "enforced": true,
    "owasp_category": "A01"
  }
}

# Check for missing user ownership validation
violations := violation {
  some scanner
  scanner := input.scans[_]
  scanner.runs[_].tool.driver.name in ["Semgrep", "CodeQL"]
  finding := sarif.findings(scanner)
  
  # Look for patterns like user_id from request params used directly
  message := sarif.message(finding)
  rule_id := sarif.rule_id(finding)
  
  ownership_patterns := [
    "user_id",
    "account_id", 
    "organization_id",
    "tenant_id",
    "resource_id"
  ]
  
  some pattern := ownership_patterns[_]
  contains(lower(message), pattern)
  contains(lower(message), "authorization")
  
  violation := {
    "rule_id": "PORTAL_MISSING_OWNERSHIP_CHECK",
    "severity": "HIGH",
    "message": sprintf("Missing ownership validation for %s", [pattern]),
    "path": sarif.location(finding).path,
    "start_line": sarif.location(finding).start_line,
    "end_line": sarif.location(finding).end_line,
    "annotation_level": lib.enforcement.annotation_level("HIGH"),
    "enforced": lib.enforcement.should_fail("HIGH"),
    "owasp_category": "A01"
  }
}

# Check for consistent authorization middleware
violations := violation {
  some scanner
  scanner := input.scans[_]
  scanner.runs[_].tool.driver.name in ["Semgrep", "CodeQL"]
  finding := sarif.findings(scanner)
  
  # Check for routes without auth middleware
  contains(lower(sarif.message(finding)), "middleware")
  contains(lower(sarif.message(finding)), "authorization")
  
  violation := {
    "rule_id": "PORTAL_MISSING_AUTH_MIDDLEWARE",
    "severity": "HIGH",
    "message": "Route missing authorization middleware",
    "path": sarif.location(finding).path,
    "start_line": sarif.location(finding).start_line,
    "end_line": sarif.location(finding).end_line,
    "annotation_level": lib.enforcement.annotation_level("HIGH"),
    "enforced": lib.enforcement.should_fail("HIGH"),
    "owasp_category": "A01"
  }
}