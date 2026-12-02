
import json
from pathlib import Path
from datetime import datetime, timezone


# Project directories
ROOT_DIR = Path(__file__).resolve().parent.parent
REPORT_DIR = ROOT_DIR / "reports"

# Scanner report locations
SEMGREP_REPORT = ROOT_DIR / "semgrep-results.json"
DEPENDENCY_REPORT = REPORT_DIR / "dependency-check-report.json"
GITLEAKS_REPORT = ROOT_DIR / "gitleaks-results.json"

# Normalized output
OUTPUT_REPORT = REPORT_DIR / "normalized-findings.json"


def load_json(file_path):
    """Load a JSON report safely."""

    if not file_path.exists():
        print(f"[WARNING] Report not found: {file_path}")
        return None

    try:
        with file_path.open("r", encoding="utf-8") as file:
            return json.load(file)

    except json.JSONDecodeError:
        print(f"[ERROR] Invalid JSON: {file_path}")
        return None

    except OSError as error:
        print(f"[ERROR] Cannot read {file_path}: {error}")
        return None


def normalize_semgrep(data):
    """Convert Semgrep findings into the common format."""

    findings = []

    if not isinstance(data, dict):
        return findings

    for result in data.get("results", []):
        extra = result.get("extra", {})
        metadata = extra.get("metadata", {})
        start = result.get("start", {})

        source_severity = extra.get("severity", "WARNING").upper()

        severity_mapping = {
            "ERROR": "HIGH",
            "WARNING": "MEDIUM",
            "INFO": "LOW"
        }

        findings.append({
            "scanner": "Semgrep",
            "category": "SAST",
            "title": result.get("check_id", "Unknown rule"),
            "description": extra.get("message", ""),
            "severity": severity_mapping.get(
                source_severity, "MEDIUM"
            ),
            "source_severity": source_severity,
            "file": result.get("path", ""),
            "line": start.get("line"),
            "vulnerability_id": (
                metadata.get("cwe", [None])[0]
                if metadata.get("cwe")
                else None
            )
        })

    return findings


def normalize_dependency_check(data):
    """Extract vulnerable dependencies from Dependency-Check."""

    findings = []

    if not isinstance(data, dict):
        return findings

    for dependency in data.get("dependencies", []):
        vulnerabilities = dependency.get("vulnerabilities", [])

        for vulnerability in vulnerabilities:
            source_severity = vulnerability.get(
                "severity", "UNKNOWN"
            ).upper()

            # Dependency-Check may provide CVSS severity details.
            if source_severity == "UNKNOWN":
                cvss_v3 = vulnerability.get("cvssv3", {})
                source_severity = cvss_v3.get(
                    "baseSeverity", "UNKNOWN"
                ).upper()

            severity_mapping = {
                "CRITICAL": "CRITICAL",
                "HIGH": "HIGH",
                "MEDIUM": "MEDIUM",
                "MODERATE": "MEDIUM",
                "LOW": "LOW"
            }

            packages = dependency.get("packages", [])
            package_name = (
                packages[0].get("id")
                if packages
                else dependency.get("fileName", "Unknown")
            )

            findings.append({
                "scanner": "OWASP Dependency-Check",
                "category": "SCA",
                "title": vulnerability.get(
                    "name", vulnerability.get("source", "Dependency vulnerability")
                ),
                "description": vulnerability.get(
                    "description", "Vulnerable dependency detected"
                ),
                "severity": severity_mapping.get(
                    source_severity, "UNKNOWN"
                ),
                "source_severity": source_severity,
                "file": dependency.get("filePath", ""),
                "line": None,
                "vulnerability_id": vulnerability.get("name"),
                "package": package_name,
                "version": dependency.get("fileName", "")
            })

    return findings

def normalize_gitleaks(data):
    """Convert Gitleaks findings into the common format."""

    findings = []

    if not isinstance(data, list):
        return findings

    for result in data:
        rule_id = result.get("RuleID", "unknown")

        # Identify synthetic test findings
        is_test_finding = rule_id == "demo-api-key"

        findings.append({
            "scanner": "Gitleaks",
            "category": "Secret Scanning",
            "title": rule_id,
            "description": result.get("Description", ""),
            "severity": "HIGH",
            "source_severity": "NOT_PROVIDED",
            "file": result.get("File", ""),
            "line": result.get("StartLine"),
            "vulnerability_id": None,
            "commit": result.get("Commit", ""),
            "fingerprint": result.get("Fingerprint", ""),
            "is_test_finding": is_test_finding
        })

    return findings

def normalize_all_reports():
    """Read all scanner reports and consolidate findings."""

    all_findings = []

    semgrep_data = load_json(SEMGREP_REPORT)
    dependency_data = load_json(DEPENDENCY_REPORT)
    gitleaks_data = load_json(GITLEAKS_REPORT)

    if semgrep_data is not None:
        semgrep_findings = normalize_semgrep(semgrep_data)
        for finding in semgrep_findings:
            finding["is_test_finding"] = False
        all_findings.extend(semgrep_findings)

    if dependency_data is not None:
       dependency_findings = normalize_dependency_check(dependency_data)

        for finding in dependency_findings:
            finding["is_test_finding"] = False

        all_findings.extend(dependency_findings)
                )

    if gitleaks_data is not None:
        all_findings.extend(normalize_gitleaks(gitleaks_data))
        
    real_findings = [
        finding for finding in all_findings
        if not finding.get("is_test_finding", False)
    ]

    test_findings = [
        finding for finding in all_findings
        if finding.get("is_test_finding", False)
   ]
        normalized_report = {
        "project": "Risk-Aware DevSecOps",
        "generated_at": datetime.now(timezone.utc).isoformat(),

        "total_findings": len(all_findings),
        "real_findings": len(real_findings),
        "test_findings": len(test_findings),

        "findings": all_findings
    }

    REPORT_DIR.mkdir(parents=True, exist_ok=True)

    with OUTPUT_REPORT.open("w", encoding="utf-8") as file:
        json.dump(normalized_report, file, indent=4)

    print("\n========== NORMALIZATION SUMMARY ==========")
    print(f"Total normalized findings: {len(all_findings)}")
    print(f"Output report: {OUTPUT_REPORT}")
    print("===========================================\n")

    return normalized_report


if __name__ == "__main__":
    normalize_all_reports()
