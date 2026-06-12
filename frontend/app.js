// ==========================================================================
// CYBER DEFENSE DASHBOARD - CLIENT LOGIC (VANILLA JS)
// ==========================================================================

// Preloaded sample logs for instantaneous testing
const SAMPLE_LOGS = {
    ssh: `Jun 12 08:12:01 defense-server sshd[28451]: Invalid user admin from 198.51.100.42 port 43210 ssh2
Jun 12 08:12:03 defense-server sshd[28451]: pam_unix(sshd:auth): authentication failure; logname= uid=0 euid=0 tty=ssh ruser= rhost=198.51.100.42  user=admin
Jun 12 08:12:05 defense-server sshd[28451]: Failed password for invalid user admin from 198.51.100.42 port 43210 ssh2
Jun 12 08:12:12 defense-server sshd[28455]: Failed password for root from 198.51.100.42 port 43212 ssh2
Jun 12 08:12:18 defense-server sshd[28459]: Failed password for root from 198.51.100.42 port 43214 ssh2
Jun 12 08:12:25 defense-server sshd[28463]: Failed password for root from 198.51.100.42 port 43216 ssh2
Jun 12 08:12:32 defense-server sshd[28467]: Failed password for root from 198.51.100.42 port 43218 ssh2
Jun 12 08:12:40 defense-server sshd[28471]: Failed password for root from 198.51.100.42 port 43220 ssh2
Jun 12 08:12:48 defense-server sshd[28475]: Accepted password for root from 198.51.100.42 port 43222 ssh2
Jun 12 08:12:50 defense-server sshd[28475]: session opened for user root by (uid=0)
Jun 12 08:13:05 defense-server sshd[28490]: Received disconnect from 198.51.100.42 port 43222:11: user request
Jun 12 08:13:05 defense-server sshd[28490]: session closed for user root`,

    web: `192.0.2.105 - - [12/Jun/2026:08:15:30 +0300] "GET /index.php HTTP/1.1" 200 4502 "http://defense-site.local/" "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7)"
192.0.2.105 - - [12/Jun/2026:08:15:35 +0300] "GET /product.php?id=1%27%20UNION%20SELECT%20NULL,username,password%20FROM%20users-- HTTP/1.1" 200 8912 "http://defense-site.local/products" "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7)"
192.0.2.105 - - [12/Jun/2026:08:16:02 +0300] "GET /../../../../etc/passwd HTTP/1.1" 400 150 "-" "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7)"
192.0.2.105 - - [12/Jun/2026:08:16:15 +0300] "POST /upload.php HTTP/1.1" 200 354 "http://defense-site.local/upload" "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7)"
192.0.2.105 - - [12/Jun/2026:08:16:22 +0300] "GET /uploads/shell.php?cmd=id;%20whoami;%20uname%20-a HTTP/1.1" 200 45 "-" "curl/7.81.0"
192.0.2.105 - - [12/Jun/2026:08:16:45 +0300] "GET /admin/config.php HTTP/1.1" 403 220 "-" "Mozilla/5.0 (compatible; Nessus/10.4.1)"`,

    network: `Timestamp,Source_IP,Destination_IP,Source_Port,Destination_Port,Protocol,Action
2026-06-12T08:20:00Z,203.0.113.88,10.0.0.15,58421,21,TCP,BLOCKED
2026-06-12T08:20:01Z,203.0.113.88,10.0.0.15,58422,22,TCP,ALLOWED
2026-06-12T08:20:01Z,203.0.113.88,10.0.0.15,58423,23,TCP,BLOCKED
2026-06-12T08:20:02Z,203.0.113.88,10.0.0.15,58424,25,TCP,BLOCKED
2026-06-12T08:20:02Z,203.0.113.88,10.0.0.15,58425,80,TCP,ALLOWED
2026-06-12T08:20:03Z,203.0.113.88,10.0.0.15,58426,110,TCP,BLOCKED
2026-06-12T08:20:03Z,203.0.113.88,10.0.0.15,58427,135,TCP,BLOCKED
2026-06-12T08:20:04Z,203.0.113.88,10.0.0.15,58428,443,TCP,ALLOWED
2026-06-12T08:20:04Z,203.0.113.88,10.0.0.15,58429,445,TCP,BLOCKED
2026-06-12T08:20:05Z,203.0.113.88,10.0.0.15,58430,1433,TCP,BLOCKED
2026-06-12T08:20:05Z,203.0.113.88,10.0.0.15,58431,3306,TCP,BLOCKED
2026-06-12T08:20:06Z,203.0.113.88,10.0.0.15,58432,3389,TCP,BLOCKED
2026-06-12T08:20:06Z,203.0.113.88,10.0.0.15,58433,8080,TCP,BLOCKED`
};

let currentTaskId = null;
let pollInterval = null;
let renderedLogCount = 0;
let lastReportText = "";

document.addEventListener("DOMContentLoaded", () => {
    initApp();
});

// Initialize elements and fetch server configurations
async function initApp() {
    setupDragAndDrop();
    setupEventListeners();
    await fetchSystemConfig();
}

// Fetch system running mode
async function fetchSystemConfig() {
    try {
        const res = await fetch("/api/config");
        if (!res.ok) throw new Error("Config endpoint offline");
        const data = await res.json();
        
        const envBadge = document.getElementById("env-mode");
        if (data.is_simulation) {
            envBadge.innerText = "SIMULATION MODE";
            envBadge.className = "value mode-badge simulation";
        } else {
            envBadge.innerText = `${data.llm_provider.toUpperCase()} LLM ACTIVE`;
            envBadge.className = "value mode-badge llm";
        }
    } catch (err) {
        console.error("[-] Failed to fetch configuration:", err);
    }
}

// Load sample logs into the text area
window.loadSample = function(type) {
    const textarea = document.getElementById("log-text");
    if (SAMPLE_LOGS[type]) {
        textarea.value = SAMPLE_LOGS[type];
        addConsoleLog("SYSTEM", `Loaded sample ${type.toUpperCase()} log into raw content viewer.`);
    }
};

// Setup Drag & Drop File Handling
function setupDragAndDrop() {
    const dropZone = document.getElementById("drop-zone");
    const fileInput = document.getElementById("file-input");

    dropZone.addEventListener("click", () => fileInput.click());

    dropZone.addEventListener("dragover", (e) => {
        e.preventDefault();
        dropZone.classList.add("dragover");
    });

    ["dragleave", "dragend"].forEach(type => {
        dropZone.addEventListener(type, () => {
            dropZone.classList.remove("dragover");
        });
    });

    dropZone.addEventListener("drop", (e) => {
        e.preventDefault();
        dropZone.classList.remove("dragover");
        
        if (e.dataTransfer.files.length > 0) {
            handleFile(e.dataTransfer.files[0]);
        }
    });

    fileInput.addEventListener("change", () => {
        if (fileInput.files.length > 0) {
            handleFile(fileInput.files[0]);
        }
    });
}

function handleFile(file) {
    const reader = new FileReader();
    reader.onload = (e) => {
        document.getElementById("log-text").value = e.target.result;
        addConsoleLog("SYSTEM", `Ingested file upload: ${file.name} (${file.size} bytes).`);
    };
    reader.readAsText(file);
}

// Button Events
function setupEventListeners() {
    const analyzeBtn = document.getElementById("analyze-btn");
    const downloadBtn = document.getElementById("download-report-btn");

    analyzeBtn.addEventListener("click", triggerAnalysis);
    downloadBtn.addEventListener("click", downloadReport);
}

// Trigger analysis via POST request
async function triggerAnalysis() {
    const logsContent = document.getElementById("log-text").value.trim();
    if (!logsContent) {
        alert("Please paste logs or upload a log file first.");
        return;
    }

    resetDashboardState();
    addConsoleLog("SYSTEM", "Spawning agent coordination workspace...");

    try {
        const formData = new FormData();
        formData.append("text", logsContent);

        const response = await fetch("/api/analyze", {
            method: "POST",
            body: formData
        });

        if (!response.ok) {
            const errData = await response.json();
            throw new Error(errData.detail || "Server error occurred");
        }

        const data = await response.json();
        currentTaskId = data.task_id;
        
        addConsoleLog("SYSTEM", `Analysis task initialized on server. Task UUID: ${currentTaskId}`);
        
        // Start polling for status
        pollInterval = setInterval(pollTaskStatus, 500);
        
    } catch (err) {
        addConsoleLog("SYSTEM", `Failed to start analysis: ${err.message}`, "error");
        document.getElementById("stat-status").innerText = "Failed";
        document.getElementById("stat-status").className = "stat-val text-muted severity-critical";
    }
}

// Poll Task Status Endpoint
async function pollTaskStatus() {
    if (!currentTaskId) return;

    try {
        const response = await fetch(`/api/status/${currentTaskId}`);
        if (!response.ok) throw new Error("Status query failed");
        
        const data = await response.json();
        
        // Update stats
        document.getElementById("stat-log-type").innerText = data.log_type;
        document.getElementById("stat-anomalies").innerText = data.anomalies_count;
        document.getElementById("stat-status").innerText = data.status.toUpperCase();
        
        if (data.status === "processing") {
            document.getElementById("stat-status").className = "stat-val blink";
        }

        // Render console steps in real-time
        renderConsoleSteps(data.step_logs);

        // Render Graph Visualization Node Highlights
        updateAgentGraph(data.current_step);

        if (data.status === "completed") {
            clearInterval(pollInterval);
            pollInterval = null;
            
            // Finish analysis tasks
            handleAnalysisCompleted(data);
        } else if (data.status === "failed") {
            clearInterval(pollInterval);
            pollInterval = null;
            handleAnalysisFailed(data);
        }

    } catch (err) {
        console.error("Error polling task:", err);
        clearInterval(pollInterval);
        pollInterval = null;
        addConsoleLog("SYSTEM", "Lost connection to server while polling task status.", "error");
    }
}

// Render console steps with thinking details
function renderConsoleSteps(stepLogs) {
    if (!stepLogs) return;

    const consoleLogs = document.getElementById("console-logs");
    
    // Only render new steps
    for (let i = renderedLogCount; i < stepLogs.length; i++) {
        const log = stepLogs[i];
        const timestamp = getFormattedTime();
        
        // Main activity message
        const logLine = document.createElement("div");
        logLine.className = "console-line system-line";
        logLine.innerHTML = `
            <span class="timestamp">[${timestamp}]</span>
            <span class="source">[${log.agent.toUpperCase()}]</span>
            <span class="msg">${log.message}</span>
        `;
        consoleLogs.appendChild(logLine);
        
        // Agent detailed thinking process (if provided)
        if (log.thinking) {
            const thinkingLine = document.createElement("div");
            thinkingLine.className = `console-line agent-thinking ${log.step.split(" ")[0]}`;
            thinkingLine.innerHTML = `↳ <em>Thinking: ${log.thinking}</em>`;
            consoleLogs.appendChild(thinkingLine);
        }
        
        consoleLogs.scrollTop = consoleLogs.scrollHeight;
    }
    
    renderedLogCount = stepLogs.length;
}

// Animate Agent Nodes based on current step
function updateAgentGraph(currentStep) {
    const nodes = {
        ingest: document.getElementById("node-ingest"),
        detect: document.getElementById("node-detect"),
        classify: document.getElementById("node-classify"),
        report: document.getElementById("node-report")
    };
    
    const nodeSequence = ["ingest", "detect", "classify", "report"];
    const currentIdx = nodeSequence.indexOf(currentStep);
    
    nodeSequence.forEach((nodeKey, idx) => {
        const nodeEl = nodes[nodeKey];
        if (!nodeEl) return;
        
        // Reset states
        nodeEl.classList.remove("active", "completed");
        const badge = nodeEl.querySelector(".node-status-badge");
        badge.innerText = "Idle";
        
        if (idx === currentIdx) {
            // Node is active
            nodeEl.classList.add("active");
            badge.innerText = "Active";
        } else if (idx < currentIdx && currentIdx !== -1) {
            // Node is completed
            nodeEl.classList.add("completed");
            badge.innerText = "Completed";
        }
    });

    // Special logic for final completed state
    if (currentStep === "completed") {
        nodeSequence.forEach(nodeKey => {
            const nodeEl = nodes[nodeKey];
            nodeEl.classList.add("completed");
            nodeEl.querySelector(".node-status-badge").innerText = "Completed";
        });
    }
}

// Finalize successful analysis
function handleAnalysisCompleted(data) {
    addConsoleLog("SYSTEM", "Agent collaboration finalized. Displaying incident security report.");
    
    // Set Status
    document.getElementById("stat-status").innerText = "Completed";
    document.getElementById("stat-status").className = "stat-val status-ok";
    
    // Determine overall severity
    let maxSeverity = "LOW";
    if (data.classifications_count > 0) {
        // Parse from report or set default
        const severities = data.step_logs.map(s => s.message);
        const reportText = data.report.toUpperCase();
        if (reportText.includes("CRITICAL")) maxSeverity = "CRITICAL";
        else if (reportText.includes("HIGH")) maxSeverity = "HIGH";
        else if (reportText.includes("MEDIUM")) maxSeverity = "MEDIUM";
    }
    
    // Update Severity stat card
    const sevCard = document.getElementById("stat-severity");
    sevCard.innerText = maxSeverity;
    
    if (maxSeverity === "CRITICAL") sevCard.className = "stat-val severity-critical";
    else if (maxSeverity === "HIGH") sevCard.className = "stat-val severity-high";
    else if (maxSeverity === "MEDIUM") sevCard.className = "stat-val severity-medium";
    else sevCard.className = "stat-val severity-low";

    // Render markdown report
    const reportView = document.getElementById("report-view");
    lastReportText = data.report;
    
    reportView.innerHTML = `
        <div class="markdown-report">
            ${marked.parse(data.report)}
        </div>
    `;
    
    // Show download button
    document.getElementById("download-report-btn").style.display = "block";
}

// Handle task execution failure
function handleAnalysisFailed(data) {
    addConsoleLog("SYSTEM", "Workflow failed during execution.", "error");
    
    document.getElementById("stat-status").innerText = "Failed";
    document.getElementById("stat-status").className = "stat-val severity-critical";
    
    const reportView = document.getElementById("report-view");
    reportView.innerHTML = `
        <div class="empty-report-state">
            <i class="fa-solid fa-triangle-exclamation severity-critical" style="font-size: 4rem;"></i>
            <h3>Analysis Execution Failed</h3>
            <p>${data.error || "An error occurred during agent collaboration."}</p>
        </div>
    `;
}

// Download markdown file
function downloadReport() {
    if (!lastReportText) return;
    
    const blob = new Blob([lastReportText], { type: "text/markdown" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = `incident_report_${currentTaskId.substring(0, 8)}.md`;
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
    URL.revokeObjectURL(url);
}

// Helper: Clear UI States
function resetDashboardState() {
    clearInterval(pollInterval);
    pollInterval = null;
    renderedLogCount = 0;
    lastReportText = "";
    
    document.getElementById("stat-severity").innerText = "Analyzing...";
    document.getElementById("stat-severity").className = "stat-val text-muted";
    document.getElementById("stat-anomalies").innerText = "0";
    document.getElementById("stat-log-type").innerText = "Analyzing...";
    document.getElementById("stat-status").innerText = "Processing";
    document.getElementById("stat-status").className = "stat-val blink";
    
    document.getElementById("download-report-btn").style.display = "none";
    
    // Clear Console
    const consoleLogs = document.getElementById("console-logs");
    consoleLogs.innerHTML = "";
    
    // Reset Graph UI Nodes
    const nodes = ["ingest", "detect", "classify", "report"];
    nodes.forEach(nodeKey => {
        const nodeEl = document.getElementById(`node-${nodeKey}`);
        nodeEl.classList.remove("active", "completed");
        nodeEl.querySelector(".node-status-badge").innerText = "Idle";
    });
    
    // Reset Report Viewer
    document.getElementById("report-view").innerHTML = `
        <div class="empty-report-state">
            <i class="fa-solid fa-arrows-spin fa-spin security-shield"></i>
            <h3>Analyzing System Logs...</h3>
            <p>Our agent nodes are running threat heuristics and cross-referencing findings. Please wait.</p>
        </div>
    `;
}

// Helper: Console Log Appender
function addConsoleLog(source, msg, type = "info") {
    const consoleLogs = document.getElementById("console-logs");
    const timestamp = getFormattedTime();
    
    const logLine = document.createElement("div");
    logLine.className = `console-line system-line ${type === "error" ? "severity-critical" : ""}`;
    logLine.innerHTML = `
        <span class="timestamp">[${timestamp}]</span>
        <span class="source">[${source.toUpperCase()}]</span>
        <span class="msg">${msg}</span>
    `;
    consoleLogs.appendChild(logLine);
    consoleLogs.scrollTop = consoleLogs.scrollHeight;
}

// Helper: Get Time HH:MM:SS
function getFormattedTime() {
    const now = new Date();
    const pad = (num) => String(num).padStart(2, '0');
    return `${pad(now.getHours())}:${pad(now.getMinutes())}:${pad(now.getSeconds())}`;
}
