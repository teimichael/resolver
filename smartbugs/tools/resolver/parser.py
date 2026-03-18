import sb.parse_utils

VERSION = "2026/03/14"

FINDINGS = {
    "cei_violation",
    "assertion_warning",
    "arithmetic_warning",
}

def parse(exit_code, log, output):
    findings, infos = [], set()
    errors, fails = sb.parse_utils.errors_fails(exit_code, log)
    
    for line in log:
        if "[ERROR]" in line and "CEI violation" in line:
            msgs = line.split("[ERROR]", 1)[1].strip()
            # Try to extract contract and function: e.g. "Vulnerable.withdraw: CEI violation..."
            contract, function = None, None
            if ":" in msgs:
                prefix = msgs.split(":", 1)[0].strip()
                if "." in prefix:
                    contract, function = prefix.split(".", 1)
                else:
                    contract = prefix
            
            finding = {
                "name": "cei_violation",
                "message": msgs,
                "severity": "high"
            }
            if contract: finding["contract"] = contract
            if function: finding["function"] = function
            findings.append(finding)
            
        elif "[WARNING]" in line and "Assertion" in line:
            msgs = line.split("[WARNING]", 1)[1].strip()
            contract, function = None, None
            if ":" in msgs:
                prefix = msgs.split(":", 1)[0].strip()
                if "." in prefix:
                    contract, function = prefix.split(".", 1)
                else:
                    contract = prefix
                    
            finding = {
                "name": "assertion_warning",
                "message": msgs,
                "severity": "medium"
            }
            if contract: finding["contract"] = contract
            if function: finding["function"] = function
            findings.append(finding)

        elif "[WARNING]" in line and "Potential arithmetic overflow/underflow" in line:
            msgs = line.split("[WARNING]", 1)[1].strip()
            contract, function = None, None
            if ":" in msgs:
                prefix = msgs.split(":", 1)[0].strip()
                if "." in prefix:
                    contract, function = prefix.split(".", 1)
                else:
                    contract = prefix

            finding = {
                "name": "arithmetic_warning",
                "message": msgs,
                "severity": "medium"
            }
            if contract: finding["contract"] = contract
            if function: finding["function"] = function
            findings.append(finding)
            
        elif "solc error:" in line:
            errors.add("solc error")
            
    return findings, infos, errors, fails
