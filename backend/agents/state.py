from typing import TypedDict, List, Dict, Any

class AgentState(TypedDict):
    raw_logs: str                        # Raw log file contents uploaded by the user
    log_type: str                        # Type of logs (e.g., 'SSH', 'Web', 'Network', 'Unknown')
    parsed_logs: List[Dict[str, Any]]    # Structured log entries
    anomalies: List[Dict[str, Any]]      # Detected anomalies and suspicious behaviors
    classifications: List[Dict[str, Any]]# Detailed classifications and severity ratings
    report: str                          # Final security assessment markdown report
    current_step: str                    # Active step in graph (e.g., 'ingest', 'detect', etc.)
    step_logs: List[Dict[str, Any]]      # Audited reasoning logs for frontend UI consumption
