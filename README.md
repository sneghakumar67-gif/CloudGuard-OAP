# CloudGuard-OAP

CloudGuard-OAP is an AI-assisted operational action platform for safely inspecting and executing cloud, Kubernetes, and Docker operations. It combines policy evaluation, risk analysis, sequence detection, human approval, and execution tracking behind a FastAPI web interface.

## Features

- Policy checks for Docker container creation
- Risk and blast-radius analysis
- Multi-step attack and suspicious sequence detection
- Human approval workflow for medium-risk actions
- Docker, AWS, and Kubernetes action executors
- FastAPI backend with a browser-based frontend
- Activity, status, approval, health, and command APIs
- CI syntax validation through GitHub Actions

## Architecture

- `backend/main.py` - FastAPI application, command parsing, API routes, and static frontend
- `backend/static/` - Web interface assets
- `policy_engine.py` - Docker policy evaluation
- `aws_policy_engine.py` - AWS policy evaluation
- `kubernetes_policy_engine.py` - Kubernetes policy evaluation
- `risk_engine.py` and provider-specific risk engines - Risk scoring
- `sequence_detector.py` - Multi-step action analysis
- `approval.py` - In-memory human approval state
- `docker_executor.py`, `aws_executor.py`, `kubernetes_executor.py` - Provider execution adapters
- `policies/` - JSON/YAML policy definitions

## Requirements

- Python 3.13 recommended
- Docker (optional, for local or remote container execution)
- Ollama with the `mistral` model (for the AI action interface)
- AWS credentials (optional, for AWS operations)
- Kubernetes credentials such as a configured kubeconfig (optional)
- A valid APORT passport if guardrails are enabled

## Installation

```bash
python -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip
python -m pip install -r requirements.txt
```

Create an optional `.env` file for environment-specific settings:

```env
REMOTE_DOCKER_URL=http://<docker-executor-host>/execute
REMOTE_DOCKER_TOKEN=<bearer-token>
OLLAMA_URL=http://<ollama-host>:11434
```

AWS operations use the standard AWS credential environment variables or AWS configuration files. Kubernetes operations use the standard Kubernetes configuration available to the process.

## Running the Application

Start the FastAPI server from the repository root:

```bash
uvicorn backend.main:app --host 0.0.0.0 --port 8000 --reload
```

Open `http://localhost:8000` in a browser.

Interactive API documentation is available at:

- `http://localhost:8000/docs`
- `http://localhost:8000/redoc`

## Configuration

`config.yaml` selects the guardrails mode and passport path:

```yaml
mode: local
passport_path: /path/to/passport.oap-v1.json
```

Docker policy rules are stored in `policies/docker.container.create.v1.json`. The default policy allows the `nginx`, `ubuntu`, and `python` images, permits publishing ports, and blocks privileged containers and `--cap-add=ALL`.

## API Overview

- `POST /api/command` - Submit an operational command
- `POST /api/approval/approve` - Approve a pending action
- `POST /api/approval/deny` - Deny a pending action
- `GET /api/status` - Read execution-stage status
- `GET /api/approval` - Read the pending approval state
- `GET /api/activity` - Read recent action activity
- `GET /api/health` - Check backend health

## Testing

Run the Python syntax check used by CI:

```bash
python -m compileall -q backend *.py
```

Run the included unit-style tests where their dependencies are available:

```bash
python -m unittest test_policy_engine.py test_docker_executor.py
```

Additional phase and guardrail tests can be executed individually:

```bash
python phase2_test.py
python phase3_agent.py
python phase4_agent.py
python phase6_agent.py
```

## Security Notes

- Do not commit `.env` files or credentials.
- The remote Docker executor requires both `REMOTE_DOCKER_URL` and `REMOTE_DOCKER_TOKEN` for real execution.
- Privileged Docker operations and risky sequences should remain denied or require explicit human approval.
- Review AWS, Kubernetes, and Docker policies before extending supported actions.

## CI

GitHub Actions validates Python syntax for pushes and pull requests targeting `main` using Python 3.13.