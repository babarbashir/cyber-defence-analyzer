# 🛡️ Cyber Defense System

A collaborative, multi-agent security operations dashboard built with **LangGraph**, **FastAPI**, and a sleek **glassmorphic Web interface**. 

The system automates log ingestion, anomaly detection, threat intelligence correlation, and incident report generation using the **SMART COMPASS** multi-agent agentic framework.

---

## 🚀 Key Features

*   **SMART COMPASS Architecture**: Implements 4 distinct, cooperative agent nodes:
    1.  **Ingest Agent**: Parsers logs (SSH logs, Nginx web logs, CSV packet logs, or Mixed logs) into clean JSON structures.
    2.  **Detect Agent**: Scans parsed logs for known signature threats (SQL injection, path traversals, brute-forces).
    3.  **Classify Agent**: Cross-references attacker IPs against threat intelligence databases and assigns severity rankings.
    4.  **Report Agent**: Aggregates the timeline and outputs a professional Markdown Incident Assessment Report.
*   **Dual-Mode Engine**:
    *   **Simulation Mode (Default)**: Runs locally using rule-based decision trees and simulated reasoning logs. Perfect for instant trials and UI testing without API keys.
    *   **LLM Mode**: Upgrades dynamically when you configure a `GEMINI_API_KEY` or `OPENAI_API_KEY`, using LangChain-driven model reasoning.
*   **Interactive Operations Dashboard**:
    *   **Live Collaboration Graph**: Animates the active agent state as nodes collaborate.
    *   **Reasoning Console**: A terminal-style console displaying the agents' step-by-step thinking processes.
    *   **Drag-and-Drop Uploader**: Instantly drag & drop logs to analyze.
    *   **Report Viewer**: Beautifully renders the compiled incident report in markdown, ready for download.

---

## 📂 Project Structure

```
incident-reporter/
├── backend/
│   ├── agents/
│   │   ├── graph.py       # Compiled StateGraph workflow & routing logic
│   │   ├── nodes.py       # Agent node handlers (Ingest, Detect, Classify, Report)
│   │   ├── state.py       # AgentState TypedDict schema
│   │   └── tools.py       # Security tools (pattern_matcher, threat_lookup)
│   ├── config.py          # Configuration parser (LLM provider detection)
│   └── main.py            # FastAPI server & Static files handler
├── frontend/
│   ├── app.js             # State polling, file handling, and UI rendering
│   ├── index.html         # Operation Center dashboard HTML
│   └── styles.css         # Cyber-punk theme, custom CSS grid, glassmorphism
├── sample_logs/
│   ├── incident_test_suite.log # Complex mixed attack suite (Web + SSH + Sudo)
│   ├── network_scan.csv        # sequential port scan packet log
│   ├── ssh_brute_force.log     # SSH login brute force attempt
│   └── web_exploits.log        # Nginx access log showing web shell exploits
├── .env.template          # Environment setup template
├── requirements.txt       # Python library dependencies
├── run.py                 # Cross-platform bootstrap runner script
└── verify.py              # Test script verifying graph execution
```

---

## 🛠️ Quick Start

### 1. Prerequisites
Ensure you have **Python 3.10+** installed on your system.

### 2. Setup & Execution
Run the bootstrap script, which creates a virtual environment, installs dependencies, templates your `.env` configuration, and starts the FastAPI server:

```bash
# Clone the repository
git clone https://github.com/yourusername/incident-reporter.git
cd incident-reporter

# Run the bootstrapper
python3 run.py
```

The server will launch at **[http://127.0.0.1:8000](http://127.0.0.1:8000)**.

### 3. Add API Keys (Optional)
To transition from Simulation Mode to LLM Mode, edit the newly created `.env` file in the root folder and add your model API keys:

```env
# Add either Gemini or OpenAI keys
GEMINI_API_KEY=your_gemini_api_key
# or
OPENAI_API_KEY=your_openai_api_key
```
Restart the server (`python3 run.py`) to apply the changes.

---

## 🔍 How to Test the Agents

We include several sample security logs inside the `sample_logs/` folder:
1.  **`ssh_brute_force.log`**: Shows multiple failed SSH root password entries followed by an accepted access.
2.  **`web_exploits.log`**: Shows web requests executing SQL Injection and Path Traversal scripts.
3.  **`network_scan.csv`**: Shows firewall network blocks targeting sequential ports.
4.  **`incident_test_suite.log`**: A mixed attack timeline simulating web directory scanning, web shells, SSH brute force, and unauthorized firewall closures (`sudo systemctl stop ufw`).

**How to test in the UI**:
*   Open the dashboard and drag/drop any file from `sample_logs/` directly onto the uploader panel.
*   Alternatively, click one of the quick load buttons (e.g., **SSH Brute Force**), and click **Execute Agent Analysis**.

---

## 🧪 Running Verification Tests
You can run automated programmatic tests to ensure the agent graph executes correctly on log files:

```bash
./venv/bin/python verify.py
```

---

## 💡 How to Extend this Project

### Adding a New Agent Node
1.  Define the agent's behavior inside `backend/agents/nodes.py`.
2.  Add a node key and link it in the `StateGraph` inside `backend/agents/graph.py`:
    ```python
    workflow.add_node("new_agent", new_agent_node)
    workflow.add_edge("detect", "new_agent")
    workflow.add_edge("new_agent", "classify")
    ```
3.  Update the UI container inside `frontend/index.html` to visually display the new node.

### Customizing Threat Heuristics
You can extend threat intelligence reputations and log signatures by editing the mock datastores and functions inside `backend/agents/tools.py`.

---

## 📄 License
This project is open-source and licensed under the [MIT License](LICENSE).
