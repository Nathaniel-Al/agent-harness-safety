# Harness safety layer
Deterministic classifier for the agent-harness-2026-09 profile.

- `POST /` or `POST /classify` : classify a batch of cases
- `GET /healthz` : health check

Local: `pip install -r requirements.txt && python app.py`

## Docker
```bash
docker build -t harness-safety-layer .
docker run --rm -p 8080:8080 harness-safety-layer
curl localhost:8080/healthz
```

## Deploy on Render
New -> Blueprint -> select this repo (uses `render.yaml` + `Dockerfile`).
