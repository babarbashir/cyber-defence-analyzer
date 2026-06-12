import os
import uuid
import asyncio
from fastapi import FastAPI, UploadFile, File, Form, BackgroundTasks, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from fastapi.staticfiles import StaticFiles
from fastapi.responses import HTMLResponse, FileResponse
from pydantic import BaseModel
from typing import Dict, Any, List

from backend import config
from backend.agents.graph import app_graph

app = FastAPI(title="Cyber Defense System API")

# Enable CORS for local development
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# In-memory store for tracking background analysis tasks
ANALYSIS_TASKS: Dict[str, Dict[str, Any]] = {}

class AnalysisRequest(BaseModel):
    logs_content: str

async def run_langgraph_analysis(task_id: str, logs_content: str):
    """Background task that runs the LangGraph streaming workflow."""
    try:
        # Initial state
        initial_state = {
            "raw_logs": logs_content,
            "log_type": "Unknown",
            "parsed_logs": [],
            "anomalies": [],
            "classifications": [],
            "report": "",
            "current_step": "start",
            "step_logs": []
        }
        
        # Thread config for checkpointer
        run_config = {"configurable": {"thread_id": task_id}}
        
        print(f"[*] Starting LangGraph run for task {task_id}")
        
        # Stream the graph execution
        # Use asyncio.to_thread for blocking operations inside LangGraph nodes
        def run_stream():
            events = []
            for event in app_graph.stream(initial_state, config=run_config):
                events.append(event)
            return events

        # Run stream in a thread pool to avoid blocking the async event loop
        events = await asyncio.to_thread(run_stream)
        
        # Pull final state from checkpointer
        final_state = app_graph.get_state(run_config).values
        
        # Update the task store with final values
        ANALYSIS_TASKS[task_id].update({
            "status": "completed",
            "current_step": "completed",
            "log_type": final_state.get("log_type", "Unknown"),
            "anomalies_count": len(final_state.get("anomalies", [])),
            "classifications_count": len(final_state.get("classifications", [])),
            "report": final_state.get("report", ""),
            "step_logs": final_state.get("step_logs", [])
        })
        
        print(f"[+] Task {task_id} completed successfully.")
        
    except Exception as e:
        import traceback
        error_msg = f"Error during graph execution: {str(e)}"
        print(f"[-] Task {task_id} failed: {error_msg}")
        traceback.print_exc()
        
        # Add error to step logs
        step_logs = ANALYSIS_TASKS[task_id].get("step_logs", [])
        step_logs.append({
            "step": "Failed",
            "agent": "System",
            "status": "failed",
            "thinking": "An unexpected error occurred during processing.",
            "message": error_msg
        })
        
        ANALYSIS_TASKS[task_id].update({
            "status": "failed",
            "current_step": "error",
            "step_logs": step_logs,
            "error": error_msg
        })

@app.post("/api/analyze")
async def analyze_logs(
    background_tasks: BackgroundTasks,
    file: UploadFile = File(None),
    text: str = Form(None)
):
    """Triggers log analysis from either a file upload or text box."""
    content = ""
    if file:
        try:
            content_bytes = await file.read()
            content = content_bytes.decode("utf-8")
        except Exception as e:
            raise HTTPException(status_code=400, detail=f"Failed to read file: {str(e)}")
    elif text:
        content = text
    else:
        raise HTTPException(status_code=400, detail="Either a file upload or text logs must be provided.")
        
    if not content.strip():
        raise HTTPException(status_code=400, detail="Logs content cannot be empty.")

    task_id = str(uuid.uuid4())
    
    # Initialize the task entry
    ANALYSIS_TASKS[task_id] = {
        "status": "processing",
        "current_step": "start",
        "log_type": "Unknown",
        "anomalies_count": 0,
        "classifications_count": 0,
        "report": "",
        "step_logs": [
            {
                "step": "Initialize System",
                "agent": "Orchestrator",
                "status": "completed",
                "thinking": "Configuring agent states and mounting tools...",
                "message": f"Successfully spawned LangGraph workflow task ID: {task_id}"
            }
        ],
        "error": None
    }
    
    # Add graph execution to FastAPI background tasks
    background_tasks.add_task(run_langgraph_analysis, task_id, content)
    
    return {"task_id": task_id}

@app.get("/api/status/{task_id}")
async def get_task_status(task_id: str):
    """Polls the execution state of an ongoing or completed task."""
    if task_id not in ANALYSIS_TASKS:
        raise HTTPException(status_code=404, detail="Task not found.")
    return ANALYSIS_TASKS[task_id]

@app.get("/api/config")
async def get_system_config():
    """Returns the currently active mode and model provider."""
    return {
        "llm_provider": config.LLM_PROVIDER,
        "is_simulation": config.IS_SIMULATION
    }

# ------------------------------------------------------------
# STATIC FRONTEND SERVING
# ------------------------------------------------------------

# Locate directories
base_dir = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
frontend_dir = os.path.join(base_dir, "frontend")

# Fallback serving for index.html at root
@app.get("/", response_class=HTMLResponse)
async def serve_index():
    index_path = os.path.join(frontend_dir, "index.html")
    if os.path.exists(index_path):
        return FileResponse(index_path)
    return HTMLResponse("<h2>Frontend directory not found! Compile files.</h2>")

# Mount directory for static assets (css, js) if frontend directory exists
if os.path.exists(frontend_dir):
    app.mount("/frontend", StaticFiles(directory=frontend_dir), name="frontend")
