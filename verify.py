#!/usr/bin/env python3
import sys
import os

# Ensure project root is on PYTHONPATH
sys.path.append(os.path.dirname(os.path.abspath(__file__)))

def run_verification():
    print("==================================================")
    print("     Verifying Cyber Defense System Backend       ")
    print("==================================================")

    # 1. Test backend imports
    print("[*] Testing module imports...")
    try:
        from backend import config
        from backend.agents.state import AgentState
        from backend.agents.tools import pattern_matcher, threat_lookup
        from backend.agents.nodes import ingest_node, detect_node, classify_node, report_node
        from backend.agents.graph import app_graph
        print("[+] All modules imported successfully.")
    except Exception as e:
        print(f"[-] Import verification failed: {e}")
        sys.exit(1)

    # 2. Test Configuration
    print(f"[*] Config Status -> Provider: {config.LLM_PROVIDER.upper()}, Simulation: {config.IS_SIMULATION}")

    # 3. Dry-run test of the compiled LangGraph workflow
    print("[*] Executing dry-run test of LangGraph state machine...")
    
    # Load SSH sample logs
    sample_log = """
Jun 12 08:12:12 defense-server sshd[28455]: Failed password for root from 198.51.100.42 port 43212 ssh2
Jun 12 08:12:48 defense-server sshd[28475]: Accepted password for root from 198.51.100.42 port 43222 ssh2
"""
    
    # Initialize state
    initial_state = {
        "raw_logs": sample_log,
        "log_type": "Unknown",
        "parsed_logs": [],
        "anomalies": [],
        "classifications": [],
        "report": "",
        "current_step": "start",
        "step_logs": []
    }
    
    try:
        # We run the graph synchronously for verification
        result = app_graph.invoke(initial_state, config={"configurable": {"thread_id": "verify-test"}})
        
        print("[+] LangGraph execution completed successfully.")
        print("--------------------------------------------------")
        print(f"Resulting Log Type: {result.get('log_type')}")
        print(f"Parsed Logs Count : {len(result.get('parsed_logs', []))}")
        print(f"Anomalies Count   : {len(result.get('anomalies', []))}")
        print(f"Classifications   : {len(result.get('classifications', []))}")
        print("--------------------------------------------------")
        
        # Validate state outcomes
        assert result.get("log_type") == "SSH", "Log type should be identified as 'SSH'"
        assert len(result.get("parsed_logs", [])) == 2, "Should have parsed 2 log lines"
        assert len(result.get("anomalies", [])) == 2, "Should have detected 2 anomalies (Failed + Accepted)"
        assert len(result.get("classifications", [])) == 2, "Should have classified 2 risks"
        assert len(result.get("report", "")) > 100, "Markdown report should be compiled"
        
        print("[+] All verification checks PASSED.")
        print("==================================================")
        return True
        
    except AssertionError as ae:
        print(f"[-] Verification Assert Error: {ae}")
        sys.exit(1)
    except Exception as e:
        print(f"[-] Execution error during verification: {e}")
        import traceback
        traceback.print_exc()
        sys.exit(1)

if __name__ == "__main__":
    run_verification()
