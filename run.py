#!/usr/bin/env python3
import os
import sys
import subprocess
import shutil

def main():
    print("==================================================")
    print("     Cyber Defense System Bootstrapper            ")
    print("==================================================")

    # 1. Determine paths
    base_dir = os.path.dirname(os.path.abspath(__file__))
    venv_dir = os.path.join(base_dir, "venv")
    
    if sys.platform == "win32":
        pip_path = os.path.join(venv_dir, "Scripts", "pip.exe")
        python_path = os.path.join(venv_dir, "Scripts", "python.exe")
    else:
        pip_path = os.path.join(venv_dir, "bin", "pip")
        python_path = os.path.join(venv_dir, "bin", "python")

    # 2. Create virtual environment if it doesn't exist
    if not os.path.exists(venv_dir):
        print(f"[*] Creating Python virtual environment in {venv_dir}...")
        try:
            subprocess.run([sys.executable, "-m", "venv", venv_dir], check=True)
            print("[+] Virtual environment created successfully.")
        except subprocess.CalledProcessError as e:
            print(f"[-] Failed to create virtual environment: {e}")
            sys.exit(1)
    else:
        print("[+] Virtual environment already exists.")

    # 3. Create .env if it doesn't exist
    env_path = os.path.join(base_dir, ".env")
    env_template_path = os.path.join(base_dir, ".env.template")
    if not os.path.exists(env_path):
        if os.path.exists(env_template_path):
            print("[*] Creating .env file from template...")
            shutil.copy(env_template_path, env_path)
            print("[+] .env file created. Modify it to add your API keys.")
        else:
            print("[-] .env.template not found. Creating a blank .env...")
            with open(env_path, "w") as f:
                f.write("PORT=8000\nHOST=127.0.0.1\n")
    else:
        print("[+] .env configuration file exists.")

    # 4. Install requirements
    req_path = os.path.join(base_dir, "requirements.txt")
    if os.path.exists(req_path):
        print("[*] Installing/updating dependencies from requirements.txt...")
        try:
            subprocess.run([pip_path, "install", "--upgrade", "pip"], check=True)
            subprocess.run([pip_path, "install", "-r", req_path], check=True)
            print("[+] Dependencies installed successfully.")
        except subprocess.CalledProcessError as e:
            print(f"[-] Dependency installation failed: {e}")
            sys.exit(1)
    else:
        print("[-] requirements.txt not found. Skipping dependency installation.")

    # 5. Start the FastAPI server
    print("[*] Launching Cyber Defense Dashboard...")
    print("==================================================")
    print("Server will start at: http://127.0.0.1:8000")
    print("Press Ctrl+C to terminate.")
    print("==================================================")

    # Add backend to PYTHONPATH so backend modules can be imported
    env = os.environ.copy()
    env["PYTHONPATH"] = base_dir

    try:
        subprocess.run([python_path, "-m", "uvicorn", "backend.main:app", "--host", "127.0.0.1", "--port", "8000", "--reload"], env=env, check=True)
    except KeyboardInterrupt:
        print("\n[+] Server terminated by user.")
    except Exception as e:
        print(f"\n[-] Server execution error: {e}")

if __name__ == "__main__":
    main()
