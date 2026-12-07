package container.image_review

import lib.sarif
import lib.enforcement
import lib.github

# Container image review policies
# Ensures container images meet security and compliance standards

# Require multi-stage builds for production images
violations := violation {
  some scanner
  scanner := input.scans[_]
  scanner.runs[_].tool.driver.name == "Trivy"
  finding := sarif.findings(scanner)
  
  # Check for single-stage builds (no multi-stage)
  contains(sarif.message(finding), "single stage")
  
  violation := {
    "rule_id": "CONTAINER_SINGLE_STAGE_BUILD",
    "severity": "MEDIUM",
    "message": "Container image uses single-stage build; multi-stage recommended for production",
    "path": sarif.location(finding).path,
    "start_line": sarif.location(finding).start_line,
    "end_line": sarif.location(finding).end_line,
    "annotation_level": "warning",
    "enforced": false,
    "owasp_category": "A05"
  }
}

# Check for running as root
violations := violation {
  some scanner
  scanner := input.scans[_]
  scanner.runs[_].tool.driver.name == "Trivy"
  finding := sarif.findings(scanner)
  
  sarif.rule_id(finding) == "DS002" ||  # Trivy: run as non-root
  contains(sarif.message(finding), "root") && contains(sarif.message(finding), "user")
  
  violation := {
    "rule_id": "CONTAINER_RUNS_AS_ROOT",
    "severity": "HIGH",
    "message": "Container runs as root user; create non-root user",
    "path": sarif.location(finding).path,
    "start_line": sarif.location(finding).start_line,
    "end_line": sarif.location(finding).end_line,
    "annotation_level": lib.enforcement.annotation_level("HIGH"),
    "enforced": lib.enforcement.should_fail("HIGH"),
    "owasp_category": "A05"
  }
}

# Check for latest tag usage
violations := violation {
  some scanner
  scanner := input.scans[_]
  scanner.runs[_].tool.driver.name == "Trivy"
  finding := sarif.findings(scanner)
  
  contains(sarif.message(finding), "latest")
  
  violation := {
    "rule_id": "CONTAINER_LATEST_TAG",
    "severity": "MEDIUM",
    "message": "Avoid using 'latest' tag; use specific version tags",
    "path": sarif.location(finding).path,
    "start_line": sarif.location(finding).start_line,
    "end_line": sarif.location(finding).end_line,
    "annotation_level": "warning",
    "enforced": false,
    "owasp_category": "A06"
  }
}

# Check for privileged containers
violations := violation {
  some scanner
  scanner := input.scans[_]
  scanner.runs[_].tool.driver.name == "Trivy"
  finding := sarif.findings(scanner)
  
  sarif.rule_id(finding) == "K8S001" ||  # Kubernetes: privileged container
  contains(sarif.message(finding), "privileged")
  
  violation := {
    "rule_id": "CONTAINER_PRIVILEGED",
    "severity": "CRITICAL",
    "message": "Container runs in privileged mode",
    "path": sarif.location(finding).path,
    "start_line": sarif.location(finding).start_line,
    "end_line": sarif.location(finding).end_line,
    "annotation_level": "failure",
    "enforced": true,
    "owasp_category": "A05"
  }
}

# Check for host network/namespace access
violations := violation {
  some scanner
  scanner := input.scans[_]
  scanner.runs[_].tool.driver.name == "Trivy"
  finding := sarif.findings(scanner)
  
  contains(sarif.message(finding), "hostNetwork") ||
  contains(sarif.message(finding), "hostPID") ||
  contains(sarif.message(finding), "hostIPC")
  
  violation := {
    "rule_id": "CONTAINER_HOST_NAMESPACE",
    "severity": "HIGH",
    "message": "Container uses host network/PID/IPC namespace",
    "path": sarif.location(finding).path,
    "start_line": sarif.location(finding).start_line,
    "end_line": sarif.location(finding).end_line,
    "annotation_level": lib.enforcement.annotation_level("HIGH"),
    "enforced": lib.enforcement.should_fail("HIGH"),
    "owasp_category": "A05"
  }
}

# Check for resource limits
violations := violation {
  some scanner
  scanner := input.scans[_]
  scanner.runs[_].tool.driver.name == "Trivy"
  finding := sarif.findings(scanner)
  
  sarif.rule_id(finding) == "K8S002" ||  # Kubernetes: missing resource limits
  contains(sarif.message(finding), "resource") && contains(sarif.message(finding), "limit")
  
  violation := {
    "rule_id": "CONTAINER_MISSING_RESOURCE_LIMITS",
    "severity": "MEDIUM",
    "message": "Container missing CPU/memory resource limits",
    "path": sarif.location(finding).path,
    "start_line": sarif.location(finding).start_line,
    "end_line": sarif.location(finding).end_line,
    "annotation_level": "warning",
    "enforced": false,
    "owasp_category": "A05"
  }
}

# Check for read-only root filesystem
violations := violation {
  some scanner
  scanner := input.scans[_]
  scanner.runs[_].tool.driver.name == "Trivy"
  finding := sarif.findings(scanner)
  
  sarif.rule_id(finding) == "DS003" ||  # Trivy: read-only root filesystem
  contains(sarif.message(finding), "read-only") && contains(sarif.message(finding), "root")
  
  violation := {
    "rule_id": "CONTAINER_READONLY_ROOTFS",
    "severity": "MEDIUM",
    "message": "Container root filesystem not read-only",
    "path": sarif.location(finding).path,
    "start_line": sarif.location(finding).start_line,
    "end_line": sarif.location(finding).end_line,
    "annotation_level": "warning",
    "enforced": false,
    "owasp_category": "A05"
  }
}

# Check for capability dropping
violations := violation {
  some scanner
  scanner := input.scans[_]
  scanner.runs[_].tool.driver.name == "Trivy"
  finding := sarif.findings(scanner)
  
  contains(sarif.message(finding), "capability") && contains(sarif.message(finding), "drop")
  
  violation := {
    "rule_id": "CONTAINER_CAPABILITIES",
    "severity": "MEDIUM",
    "message": "Container should drop unnecessary capabilities",
    "path": sarif.location(finding).path,
    "start_line": sarif.location(finding).start_line,
    "end_line": sarif.location(finding).end_line,
    "annotation_level": "warning",
    "enforced": false,
    "owasp_category": "A05"
  }
}