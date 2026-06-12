from langgraph.graph import StateGraph, START, END
from langgraph.checkpoint.memory import MemorySaver

from backend.agents.state import AgentState
from backend.agents.nodes import ingest_node, detect_node, classify_node, report_node

# Conditional routing logic after detection
def route_after_detect(state: AgentState):
    anomalies = state.get("anomalies", [])
    if len(anomalies) > 0:
        print(f"[*] Anomalies detected ({len(anomalies)}). Routing to 'classify'...")
        return "classify"
    else:
        print("[*] No anomalies detected. Routing directly to 'report'...")
        return "report"

def build_graph():
    # 1. Initialize Graph
    workflow = StateGraph(AgentState)

    # 2. Add Nodes
    workflow.add_node("ingest", ingest_node)
    workflow.add_node("detect", detect_node)
    workflow.add_node("classify", classify_node)
    workflow.add_node("report", report_node)

    # 3. Add Edges and Routing
    workflow.add_edge(START, "ingest")
    workflow.add_edge("ingest", "detect")
    
    # Conditional edge from detect to either classify or report
    workflow.add_conditional_edges(
        "detect",
        route_after_detect,
        {
            "classify": "classify",
            "report": "report"
        }
    )
    
    # Static edges
    workflow.add_edge("classify", "report")
    workflow.add_edge("report", END)

    # 4. Add Memory Persistence (Checkpointer)
    memory = MemorySaver()

    # 5. Compile the Graph
    compiled_graph = workflow.compile(checkpointer=memory)
    print("[*] LangGraph Cyber Defense agent workflow compiled successfully.")
    return compiled_graph

# Compile single graph instance for the backend
app_graph = build_graph()
