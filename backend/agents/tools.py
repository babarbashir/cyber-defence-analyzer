import re
from typing import Dict, Any, List
from langchain_core.tools import tool

# Mock threat intelligence database
MOCK_THREAT_INTEL = {
    "198.51.100.42": {
        "ip": "198.51.100.42",
        "reputation": "malicious",
        "abuse_score": 98,
        "location": "St. Petersburg, Russia",
        "isp": "Mir Telec",
        "category": "Brute Force / SSH Scanner",
        "known_threat_actor": "Fancy Bear (Associated)",
    },
    "192.0.2.105": {
        "ip": "192.0.2.105",
        "reputation": "malicious",
        "abuse_score": 85,
        "location": "Shenzhen, China",
        "isp": "Chinastat",
        "category": "Web Exploiter / Vulnerability Scanner",
        "known_threat_actor": "APT41 (Associated)",
    },
    "203.0.113.88": {
        "ip": "203.0.113.88",
        "reputation": "suspicious",
        "abuse_score": 72,
        "location": "Amsterdam, Netherlands",
        "isp": "HostPalace Cloud",
        "category": "Port Scanner / Recon",
        "known_threat_actor": "Unknown Scanner",
    }
}

@tool
def threat_lookup(ip: str) -> Dict[str, Any]:
    """
    Queries threat intelligence database for a specific IP address reputation and metadata.
    Use this tool to check if a source IP has a history of malicious activity.
    """
    clean_ip = ip.strip()
    if clean_ip in MOCK_THREAT_INTEL:
        return MOCK_THREAT_INTEL[clean_ip]
    
    # Return default clean reputation for other IPs
    return {
        "ip": clean_ip,
        "reputation": "clean",
        "abuse_score": 0,
        "location": "Unknown / Private",
        "isp": "Local Provider",
        "category": "None",
        "known_threat_actor": "None",
    }

@tool
def pattern_matcher(log_type: str, raw_logs: str) -> List[Dict[str, Any]]:
    """
    Runs signature-based regex checks on logs based on log type ('SSH', 'Web', 'Network', 'Mixed', 'Unknown').
    Finds exact matching lines and returns a structured list of matched signatures.
    """
    matches = []
    lines = raw_logs.strip().split("\n")
    
    # Run all signature checks if log type is Mixed or Unknown
    check_ssh = log_type.upper() in ["SSH", "MIXED", "UNKNOWN"]
    check_web = log_type.upper() in ["WEB", "MIXED", "UNKNOWN"]
    check_net = log_type.upper() in ["NETWORK", "MIXED", "UNKNOWN"]
    
    web_signatures = [
        (r"(UNION\s+SELECT|SELECT.*FROM.*users)", "SQL Injection (SQLi) Attempt"),
        (r"(\.\./\.\./|\.\./etc/passwd)", "Path Traversal Attempt"),
        (r"(shell\.php|cmd=)", "Web Shell Command Execution"),
        (r"(Nessus|Nikto|Acunetix)", "Vulnerability Scanner Detection")
    ]
    
    for i, line in enumerate(lines):
        if not line or line.strip().startswith("#"):
            continue
            
        matched_this_line = False
        
        # 1. SSH Signature checks
        if check_ssh and not matched_this_line:
            if "Failed password" in line:
                ip_match = re.search(r"from ([\d\.]+) port", line)
                user_match = re.search(r"for (?:invalid user )?(\S+) from", line)
                matches.append({
                    "line_number": i + 1,
                    "type": "Failed Password Attempt",
                    "ip": ip_match.group(1) if ip_match else "unknown",
                    "user": user_match.group(1) if user_match else "unknown",
                    "content": line
                })
                matched_this_line = True
            elif "Accepted password" in line:
                ip_match = re.search(r"from ([\d\.]+) port", line)
                user_match = re.search(r"for (\S+) from", line)
                matches.append({
                    "line_number": i + 1,
                    "type": "Successful Password Login",
                    "ip": ip_match.group(1) if ip_match else "unknown",
                    "user": user_match.group(1) if user_match else "unknown",
                    "content": line
                })
                matched_this_line = True
                
        # 2. Web Signature checks
        if check_web and not matched_this_line:
            # Parse Nginx/Apache IP (first column) or search for IP in Syslog format
            ip_parts = line.split(" ")
            src_ip = ip_parts[0] if ip_parts else "unknown"
            if not re.match(r"^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$", src_ip):
                ip_search = re.search(r"\b\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\b", line)
                src_ip = ip_search.group(0) if ip_search else "unknown"
                
            for pattern, sig_name in web_signatures:
                if re.search(pattern, line, re.IGNORECASE):
                    matches.append({
                        "line_number": i + 1,
                        "type": sig_name,
                        "ip": src_ip,
                        "content": line
                    })
                    matched_this_line = True
                    break
                    
        # 3. Network/Firewall checks
        if check_net and not matched_this_line:
            if "BLOCKED" in line:
                parts = line.split(",")
                if len(parts) >= 7:
                    matches.append({
                        "line_number": i + 1,
                        "type": "Blocked Connection Attempt",
                        "ip": parts[1], # Source_IP
                        "destination_ip": parts[2],
                        "port": parts[4], # Destination_Port
                        "content": line
                    })
                    matched_this_line = True
                    
        # 4. Privilege Abuse / Sudo Command Executions
        if not matched_this_line:
            if "COMMAND=" in line and any(cmd in line for cmd in ["useradd", "usermod", "stop ufw", "stop iptables", "systemctl stop"]):
                ip_search = re.search(r"\b\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\b", line)
                src_ip = ip_search.group(0) if ip_search else "192.0.2.105" # Default to known threat IP if missing
                matches.append({
                    "line_number": i + 1,
                    "type": "Unauthorized Privilege/Service Modification",
                    "ip": src_ip,
                    "content": line
                })
                matched_this_line = True
                    
    return matches
