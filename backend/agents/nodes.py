import json
import time
import csv
from io import StringIO
from typing import Dict, Any, List
from langchain_core.prompts import ChatPromptTemplate
from langchain_core.output_parsers import StrOutputParser

from backend import config
from backend.agents.state import AgentState
from backend.agents.tools import pattern_matcher, threat_lookup

# Safe imports for LLMs
try:
    from langchain_openai import ChatOpenAI
except ImportError:
    ChatOpenAI = None

try:
    from langchain_google_genai import ChatGoogleGenerativeAI
except ImportError:
    ChatGoogleGenerativeAI = None


# Helper to get active LLM based on config
def get_llm():
    if config.LLM_PROVIDER == "gemini" and ChatGoogleGenerativeAI:
        return ChatGoogleGenerativeAI(model="gemini-1.5-flash", google_api_key=config.GEMINI_API_KEY)
    elif config.LLM_PROVIDER == "openai" and ChatOpenAI:
        return ChatOpenAI(model="gpt-4o-mini", openai_api_key=config.OPENAI_API_KEY)
    return None


# Helper to parse SSH Logs deterministically
def parse_ssh_logs(raw_logs: str) -> List[Dict[str, Any]]:
    parsed = []
    lines = raw_logs.strip().split("\n")
    for i, line in enumerate(lines):
        if not line:
            continue
        # Example: Jun 12 08:12:01 defense-server sshd[28451]: Invalid user admin from 198.51.100.42 port 43210 ssh2
        parts = line.split(" sshd[")
        if len(parts) >= 2:
            header = parts[0] # Jun 12 08:12:01 defense-server
            msg_parts = parts[1].split("]: ")
            pid = msg_parts[0] if len(msg_parts) >= 2 else ""
            msg = msg_parts[1] if len(msg_parts) >= 2 else parts[1]
            
            timestamp = " ".join(header.split(" ")[:3])
            host = header.split(" ")[3] if len(header.split(" ")) > 3 else "unknown"
            
            parsed.append({
                "line_no": i + 1,
                "timestamp": timestamp,
                "host": host,
                "process": f"sshd[{pid}]",
                "message": msg,
                "raw": line
            })
    return parsed


# Helper to parse Nginx Web Logs deterministically
def parse_web_logs(raw_logs: str) -> List[Dict[str, Any]]:
    parsed = []
    lines = raw_logs.strip().split("\n")
    for i, line in enumerate(lines):
        if not line:
            continue
        # Example: 192.0.2.105 - - [12/Jun/2026:08:15:30 +0300] "GET /index.php HTTP/1.1" 200 4502 ...
        try:
            ip = line.split(" ")[0]
            time_start = line.find("[")
            time_end = line.find("]")
            timestamp = line[time_start+1:time_end] if time_start != -1 and time_end != -1 else "unknown"
            
            req_start = line.find('"')
            req_end = line.find('"', req_start + 1)
            request = line[req_start+1:req_end] if req_start != -1 and req_end != -1 else "unknown"
            
            rest = line[req_end+2:].split(" ")
            status = rest[0] if len(rest) > 0 else "unknown"
            size = rest[1] if len(rest) > 1 else "0"
            
            parsed.append({
                "line_no": i + 1,
                "timestamp": timestamp,
                "source_ip": ip,
                "request": request,
                "status_code": status,
                "response_size": size,
                "raw": line
            })
        except Exception:
            parsed.append({
                "line_no": i + 1,
                "raw": line
            })
    return parsed


# Helper to parse Network CSV Logs deterministically
def parse_network_logs(raw_logs: str) -> List[Dict[str, Any]]:
    parsed = []
    try:
        f = StringIO(raw_logs.strip())
        reader = csv.DictReader(f)
        for i, row in enumerate(reader):
            parsed.append({
                "line_no": i + 2, # Account for header
                "timestamp": row.get("Timestamp", "unknown"),
                "source_ip": row.get("Source_IP", "unknown"),
                "destination_ip": row.get("Destination_IP", "unknown"),
                "source_port": row.get("Source_Port", "0"),
                "destination_port": row.get("Destination_Port", "0"),
                "protocol": row.get("Protocol", "TCP"),
                "action": row.get("Action", "BLOCKED"),
                "raw": f"IP {row.get('Source_IP')} -> {row.get('Destination_IP')} on {row.get('Destination_Port')} ({row.get('Protocol')}) - {row.get('Action')}"
            })
    except Exception:
        # Fallback to line splitting
        lines = raw_logs.strip().split("\n")
        for i, line in enumerate(lines):
            parsed.append({"line_no": i + 1, "raw": line})
    return parsed


# Helper to parse Mixed Logs line-by-line adaptively
def parse_mixed_logs(raw_logs: str) -> List[Dict[str, Any]]:
    parsed = []
    lines = raw_logs.strip().split("\n")
    for i, line in enumerate(lines):
        line = line.strip()
        if not line or line.startswith("#"):
            continue
            
        # 1. SSH syslog entry
        if "sshd[" in line:
            parts = line.split(" sshd[")
            header = parts[0]
            msg_parts = parts[1].split("]: ")
            pid = msg_parts[0] if len(msg_parts) >= 2 else ""
            msg = msg_parts[1] if len(msg_parts) >= 2 else parts[1]
            timestamp = " ".join(header.split(" ")[:3])
            host = header.split(" ")[3] if len(header.split(" ")) > 3 else "unknown"
            parsed.append({
                "line_no": i + 1,
                "type": "SSH",
                "timestamp": timestamp,
                "host": host,
                "process": f"sshd[{pid}]",
                "message": msg,
                "raw": line
            })
            
        # 2. Sudo command entry
        elif "sudo[" in line or " sudo: " in line:
            timestamp = " ".join(line.split(" ")[:3])
            parsed.append({
                "line_no": i + 1,
                "type": "SUDO",
                "timestamp": timestamp,
                "message": line.split(":")[-1].strip() if ":" in line else line,
                "raw": line
            })
            
        # 3. Web server entry
        elif "HTTP/" in line and any(m in line for m in ["GET ", "POST ", "PUT ", "DELETE "]):
            try:
                ip = line.split(" ")[0]
                time_start = line.find("[")
                time_end = line.find("]")
                timestamp = line[time_start+1:time_end] if time_start != -1 and time_end != -1 else "unknown"
                req_start = line.find('"')
                req_end = line.find('"', req_start + 1)
                request = line[req_start+1:req_end] if req_start != -1 and req_end != -1 else "unknown"
                rest = line[req_end+2:].split(" ")
                status = rest[0]
                parsed.append({
                    "line_no": i + 1,
                    "type": "Web",
                    "timestamp": timestamp,
                    "source_ip": ip,
                    "request": request,
                    "status_code": status,
                    "raw": line
                })
            except Exception:
                parsed.append({
                    "line_no": i + 1,
                    "type": "Web",
                    "raw": line
                })
                
        # 4. Network CSV packet entry
        elif "," in line and any(proto in line for proto in ["TCP", "UDP", "ICMP"]):
            parts = line.split(",")
            if len(parts) >= 7 and parts[0] != "Timestamp":
                parsed.append({
                    "line_no": i + 1,
                    "type": "Network",
                    "timestamp": parts[0],
                    "source_ip": parts[1],
                    "destination_ip": parts[2],
                    "destination_port": parts[4],
                    "protocol": parts[5],
                    "action": parts[6],
                    "raw": line
                })
        else:
            parsed.append({
                "line_no": i + 1,
                "type": "Generic",
                "raw": line
            })
    return parsed


# ------------------------------------------------------------
# 1. INGEST NODE
# ------------------------------------------------------------
def ingest_node(state: AgentState) -> AgentState:
    print("[*] Ingest Agent running...")
    raw = state.get("raw_logs", "")
    step_logs = state.get("step_logs", [])
    
    thinking = "Analyzing log content to determine format and parse structured fields. Checking for SSH signatures, Nginx access logs, or CSV headers..."
    step_logs.append({
        "step": "Ingest Logs",
        "agent": "Log Ingestion Agent",
        "status": "processing",
        "thinking": thinking,
        "message": "Analyzing raw log layout..."
    })
    
    # Advanced Multi-Format Detection
    has_ssh = "sshd[" in raw or "Failed password" in raw
    has_web = "HTTP/" in raw or "GET /" in raw or "POST /" in raw
    has_net = "Source_IP,Destination_IP" in raw or "Destination_Port" in raw
    
    match_types = sum([has_ssh, has_web, has_net])
    
    log_type = "Unknown"
    parsed_logs = []
    
    if match_types > 1:
        log_type = "Mixed"
        parsed_logs = parse_mixed_logs(raw)
    elif has_ssh:
        log_type = "SSH"
        parsed_logs = parse_ssh_logs(raw)
    elif has_web:
        log_type = "Web"
        parsed_logs = parse_web_logs(raw)
    elif has_net:
        log_type = "Network"
        parsed_logs = parse_network_logs(raw)
    else:
        # Fallback split
        log_type = "Unknown"
        parsed_logs = [{"line_no": i+1, "raw": l} for i, l in enumerate(raw.strip().split("\n")) if l]
        
    msg = f"Detected {log_type} log format containing {len(parsed_logs)} log lines. Log parsing completed."
    step_logs[-1]["status"] = "completed"
    step_logs[-1]["message"] = msg
    
    return {
        **state,
        "log_type": log_type,
        "parsed_logs": parsed_logs,
        "current_step": "ingest",
        "step_logs": step_logs
    }


# ------------------------------------------------------------
# 2. DETECT NODE
# ------------------------------------------------------------
def detect_node(state: AgentState) -> AgentState:
    print("[*] Detect Agent running...")
    log_type = state.get("log_type", "Unknown")
    raw = state.get("raw_logs", "")
    step_logs = state.get("step_logs", [])
    
    thinking = f"Scanning parsed logs using pattern matching tools. Running signature checks for {log_type} attack vectors..."
    step_logs.append({
        "step": "Detect Anomalies",
        "agent": "Anomaly Detection Agent",
        "status": "processing",
        "thinking": thinking,
        "message": "Scanning for security anomalies and exploit attempts..."
    })
    
    # Run the pattern matcher tool
    anomalies = []
    
    if config.IS_SIMULATION:
        # Simulate thinking delay
        time.sleep(1.0)
        # Use python pattern matcher
        anomalies = pattern_matcher.invoke({"log_type": log_type, "raw_logs": raw})
    else:
        # Real LLM logic
        llm = get_llm()
        if llm:
            try:
                # Ask LLM to review logs and identify anomalies
                prompt = ChatPromptTemplate.from_messages([
                    ("system", "You are a Cyber Threat Detection Agent. Analyze the following parsed logs of type '{log_type}' and identify security anomalies (brute force, exploit attempts, policy violations). Output only a JSON list of objects. Each object MUST have: 'line_number' (int), 'type' (string, e.g. SQL Injection), 'ip' (string), and 'content' (string, line description). If no anomalies are found, return empty list []. Do not include markdown code block formatting in your raw response, just JSON."),
                    ("human", "{logs}")
                ])
                chain = prompt | llm | StrOutputParser()
                response = chain.invoke({"log_type": log_type, "logs": raw})
                # Clean markdown block markers if LLM outputs them anyway
                clean_resp = response.strip().replace("```json", "").replace("```", "").strip()
                anomalies = json.loads(clean_resp)
            except Exception as e:
                print(f"[-] LLM detection failed, falling back to regex matcher: {e}")
                anomalies = pattern_matcher.invoke({"log_type": log_type, "raw_logs": raw})
        else:
            anomalies = pattern_matcher.invoke({"log_type": log_type, "raw_logs": raw})
            
    msg = f"Identified {len(anomalies)} anomalous pattern signature(s) in the logs."
    step_logs[-1]["status"] = "completed"
    step_logs[-1]["message"] = msg
    
    return {
        **state,
        "anomalies": anomalies,
        "current_step": "detect",
        "step_logs": step_logs
    }


# ------------------------------------------------------------
# 3. CLASSIFY NODE
# ------------------------------------------------------------
def classify_node(state: AgentState) -> AgentState:
    print("[*] Classify Agent running...")
    anomalies = state.get("anomalies", [])
    step_logs = state.get("step_logs", [])
    
    thinking = "Evaluating severity and confidence scores for detected anomalies. Querying threat intelligence lookup tool to assess IP reputation, ISP details, and geographic origins..."
    step_logs.append({
        "step": "Classify Risks",
        "agent": "Risk Classification Agent",
        "status": "processing",
        "thinking": thinking,
        "message": "Querying Threat Intelligence for attacker IPs..."
    })
    
    classifications = []
    
    if not anomalies:
        step_logs[-1]["status"] = "completed"
        step_logs[-1]["message"] = "No threats found. Risk level set to LOW."
        return {
            **state,
            "classifications": [],
            "current_step": "classify",
            "step_logs": step_logs
        }
        
    unique_ips = list(set([a.get("ip", "unknown") for a in anomalies if a.get("ip") != "unknown"]))
    
    # Query threat intelligence lookup tool for each IP
    ip_intel = {}
    for ip in unique_ips:
        ip_intel[ip] = threat_lookup.invoke({"ip": ip})
        
    if config.IS_SIMULATION:
        time.sleep(1.0)
        # Construct classifications based on anomaly count and threat intelligence reputation
        for anomaly in anomalies:
            ip = anomaly.get("ip", "unknown")
            intel = ip_intel.get(ip, {"reputation": "clean", "abuse_score": 0})
            
            # Formulate severity
            abuse = intel.get("abuse_score", 0)
            if abuse >= 90:
                severity = "CRITICAL"
                confidence = 0.98
            elif abuse >= 70:
                severity = "HIGH"
                confidence = 0.88
            elif abuse >= 40:
                severity = "MEDIUM"
                confidence = 0.75
            else:
                severity = "LOW"
                confidence = 0.60
                
            classifications.append({
                "anomaly_type": anomaly.get("type", "Unknown threat"),
                "ip": ip,
                "reputation": intel.get("reputation", "unknown"),
                "abuse_score": abuse,
                "severity": severity,
                "confidence": confidence,
                "location": intel.get("location", "Unknown"),
                "actor": intel.get("known_threat_actor", "None")
            })
    else:
        llm = get_llm()
        if llm:
            try:
                # Ask LLM to merge anomalies and threat intelligence to classify security risks
                prompt = ChatPromptTemplate.from_messages([
                    ("system", "You are a Security Risk Assessment Agent. Review these detected anomalies along with Threat Intelligence data for their IP addresses. Assign a risk rating (LOW, MEDIUM, HIGH, CRITICAL), compute a confidence score (0.0 to 1.0), and provide details. Output only a JSON list of objects. Each object MUST contain: 'anomaly_type', 'ip', 'reputation', 'abuse_score' (int), 'severity' (string: LOW/MEDIUM/HIGH/CRITICAL), 'confidence' (float), 'location', and 'actor'."),
                    ("human", "Anomalies: {anomalies}\n\nThreat Intel Data: {intel}")
                ])
                chain = prompt | llm | StrOutputParser()
                response = chain.invoke({"anomalies": json.dumps(anomalies), "intel": json.dumps(ip_intel)})
                clean_resp = response.strip().replace("```json", "").replace("```", "").strip()
                classifications = json.loads(clean_resp)
            except Exception as e:
                print(f"[-] LLM classification failed, falling back to rule-based: {e}")
                # Fallback to local heuristic classifier
                for anomaly in anomalies:
                    ip = anomaly.get("ip", "unknown")
                    intel = ip_intel.get(ip, {"reputation": "clean", "abuse_score": 0})
                    classifications.append({
                        "anomaly_type": anomaly.get("type", "Unknown threat"),
                        "ip": ip,
                        "reputation": intel.get("reputation", "unknown"),
                        "abuse_score": intel.get("abuse_score", 0),
                        "severity": "HIGH" if intel.get("abuse_score", 0) > 50 else "MEDIUM",
                        "confidence": 0.85,
                        "location": intel.get("location", "Unknown"),
                        "actor": intel.get("known_threat_actor", "None")
                    })
        else:
            # Fallback
            for anomaly in anomalies:
                ip = anomaly.get("ip", "unknown")
                intel = ip_intel.get(ip, {"reputation": "clean", "abuse_score": 0})
                classifications.append({
                    "anomaly_type": anomaly.get("type", "Unknown threat"),
                    "ip": ip,
                    "reputation": intel.get("reputation", "unknown"),
                    "abuse_score": intel.get("abuse_score", 0),
                    "severity": "HIGH" if intel.get("abuse_score", 0) > 50 else "MEDIUM",
                    "confidence": 0.80,
                    "location": intel.get("location", "Unknown"),
                    "actor": intel.get("known_threat_actor", "None")
                })
                
    max_severity = "LOW"
    severities = [c.get("severity", "LOW") for c in classifications]
    if "CRITICAL" in severities:
        max_severity = "CRITICAL"
    elif "HIGH" in severities:
        max_severity = "HIGH"
    elif "MEDIUM" in severities:
        max_severity = "MEDIUM"
        
    msg = f"Security risk level classified as {max_severity} based on threat analysis."
    step_logs[-1]["status"] = "completed"
    step_logs[-1]["message"] = msg
    
    return {
        **state,
        "classifications": classifications,
        "current_step": "classify",
        "step_logs": step_logs
    }


# ------------------------------------------------------------
# 4. REPORT NODE
# ------------------------------------------------------------
def report_node(state: AgentState) -> AgentState:
    print("[*] Report Agent running...")
    log_type = state.get("log_type", "Unknown")
    anomalies = state.get("anomalies", [])
    classifications = state.get("classifications", [])
    step_logs = state.get("step_logs", [])
    
    thinking = "Compiling findings into a structured incident report. Generating detailed summaries, threat timelines, risk distributions, confidence metrics, and strategic mitigation recommendations..."
    step_logs.append({
        "step": "Generate Report",
        "agent": "Incident Reporting Agent",
        "status": "processing",
        "thinking": thinking,
        "message": "Compiling security assessment report..."
    })
    
    report_markdown = ""
    
    # Compile stats
    total_anomalies = len(anomalies)
    severities = [c.get("severity", "LOW") for c in classifications]
    risk_level = "LOW"
    if "CRITICAL" in severities:
        risk_level = "CRITICAL"
    elif "HIGH" in severities:
        risk_level = "HIGH"
    elif "MEDIUM" in severities:
        risk_level = "MEDIUM"
        
    if config.IS_SIMULATION:
        time.sleep(1.0)
        # Generate clean static report templates for simulation
        report_markdown = generate_report_template(log_type, risk_level, anomalies, classifications)
    else:
        llm = get_llm()
        if llm:
            try:
                # Ask LLM to generate professional report based on analysis findings
                prompt = ChatPromptTemplate.from_messages([
                    ("system", "You are a Senior Security Analyst. Write a detailed, executive-ready Incident Assessment Report in Markdown format based on the threat intelligence findings. Include a Title, Executive Summary, Threat Details (including tables for IP, Severity, Confidence, Location, Threat Actor), Timeline, and Mitigation Recommendations. Keep it professional, structured, and clear. Do not use placeholders."),
                    ("human", "Log Type: {log_type}\nRisk Level: {risk_level}\nAnomalies: {anomalies}\nClassifications: {classifications}")
                ])
                chain = prompt | llm | StrOutputParser()
                report_markdown = chain.invoke({
                    "log_type": log_type,
                    "risk_level": risk_level,
                    "anomalies": json.dumps(anomalies),
                    "classifications": json.dumps(classifications)
                })
            except Exception as e:
                print(f"[-] LLM report generation failed, fallback to template: {e}")
                report_markdown = generate_report_template(log_type, risk_level, anomalies, classifications)
        else:
            report_markdown = generate_report_template(log_type, risk_level, anomalies, classifications)
            
    msg = f"Generated complete incident assessment report. Risk classification: {risk_level}."
    step_logs[-1]["status"] = "completed"
    step_logs[-1]["message"] = msg
    
    return {
        **state,
        "report": report_markdown,
        "current_step": "report",
        "step_logs": step_logs
    }


def generate_report_template(log_type: str, risk_level: str, anomalies: List[Dict[str, Any]], classifications: List[Dict[str, Any]]) -> str:
    """Helper to generate detailed static markdown reports for simulation/fallback mode."""
    
    header_color = "🔴 CRITICAL" if risk_level == "CRITICAL" else ("🟠 HIGH" if risk_level == "HIGH" else "🟡 MEDIUM")
    if risk_level == "LOW":
        header_color = "🟢 LOW"
        
    report = f"""# Incident Assessment Report
**Log Type:** {log_type} Security Logs  
**System Status:** {header_color} Risk Level  
**Generated On:** {time.strftime("%Y-%m-%d %H:%M:%S")} UTC  

---

## Executive Summary
A comprehensive security review of the provided logs was performed by the collaborative agent team. The system detected **{len(anomalies)} security anomalies** which were classified. Based on anomalous behaviors and external threat intelligence reputation feeds, the overall threat level of this system is rated **{risk_level}**. Immediate containment and investigation are recommended.

---

## Threat Classification Details
The following malicious activities and IP reputes were identified:

| Log Line | Attack Vector | Source IP | Location | Severity | Confidence | Threat Actor |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
"""
    
    for c in classifications:
        # Find corresponding log line from anomalies
        line_num = "N/A"
        for a in anomalies:
            if a.get("ip") == c.get("ip") and a.get("type") == c.get("anomaly_type"):
                line_num = f"Line {a.get('line_number', '')}"
                break
                
        report += f"| {line_num} | {c.get('anomaly_type')} | `{c.get('ip')}` | {c.get('location')} | **{c.get('severity')}** | {c.get('confidence')*100:.0f}% | {c.get('actor')} |\n"
        
    report += """
---

## Incident Timeline & Analysis
1. **Log Ingestion & Parsing**: The log files were ingested and identified. The structure matches standard formats.
2. **Anomaly Detection**: Signature patterns were observed, suggesting targeted exploit attempts or automated scans against standard interfaces.
3. **Intel Verification**: Attacker IPs were cross-referenced with threat intelligence feeds:
"""

    for c in classifications:
        if c.get("abuse_score", 0) > 0:
            report += f"   * **{c.get('ip')}** was flagged with an abuse score of **{c.get('abuse_score')}/100** indicating high likelihood of being an active **{c.get('actor') if c.get('actor') != 'None' else c.get('anomaly_type')}** bot net node.\n"

    report += f"""
---

## Containment & Mitigation Recommendations
Based on the **{risk_level}** severity level, the security team recommends the following immediate action items:

"""

    if risk_level in ["CRITICAL", "HIGH"]:
        report += """1. 🚨 **IP Blocking**: Immediately drop all traffic from the malicious source IPs at the perimeter firewall or VPC security group.
2. 🔑 **Credentials Auditing**: Force lock any user accounts that registered successful logins from these anomalous sources (e.g. `root`) and rotate keys.
3. 📦 **Host Isolation**: Isolate affected servers to run a memory check and inspect files for web shell implants (e.g. `/uploads/shell.php`).
4. 🔄 **Log Retention**: Capture full system audits and shell history for forensic review.
"""
    elif risk_level == "MEDIUM":
        report += """1. 🛡️ **Rate Limiting**: Enable rate limiting at the application gateway to block automated IP scanning.
2. ⚙️ **Access Controls**: Disable password authentication for SSH and enforce secure SSH keys. Change the default port if possible.
3. 👁️ **Enhanced Monitoring**: Enable high-verbosity system logging and configure automated alerts for repeated blocked connections.
"""
    else:
        report += """1. ✅ **Routine Audit**: No active compromise detected. Perform normal scheduled software and kernel security patches.
2. 🔒 **General Hardening**: Ensure security headers (WAF rules) are active on public forms to prevent potential vulnerability probes.
"""

    return report
