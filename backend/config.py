import os
from dotenv import load_dotenv

# Load environment variables from .env
load_dotenv()

PORT = int(os.getenv("PORT", 8000))
HOST = os.getenv("HOST", "127.0.0.1")

OPENAI_API_KEY = os.getenv("OPENAI_API_KEY", "").strip()
GEMINI_API_KEY = os.getenv("GEMINI_API_KEY", "").strip()

# Automatically choose execution mode
if GEMINI_API_KEY:
    LLM_PROVIDER = "gemini"
    IS_SIMULATION = False
elif OPENAI_API_KEY:
    LLM_PROVIDER = "openai"
    IS_SIMULATION = False
else:
    LLM_PROVIDER = "simulation"
    IS_SIMULATION = True

print(f"[*] Config initialized. Provider: {LLM_PROVIDER.upper()}, Simulation Mode: {IS_SIMULATION}")
