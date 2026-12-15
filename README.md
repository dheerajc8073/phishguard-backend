# PhishGuard Backend

Flask phishing-URL risk scoring API powered by an XGBoost classifier, Google Safe Browsing checks, and live TLS/SSL verification.

## Endpoints

| Method | Path | Description |
| --- | --- | --- |
| `GET` | `/` | Service health banner |
| `GET` | `/health` | Readiness check (`200` when model is available, `503` otherwise) |
| `POST` | `/predict` | Score a JSON payload `{"url": "https://example.com"}` |

## Configuration

| Variable | Default | Description |
| --- | --- | --- |
| `PHISHGUARD_MODEL_PATH` | `model.pkl` | Path to serialized classifier |
| `GOOGLE_API_KEY` | unset | Optional Google Safe Browsing v4 API key |
| `PORT` | `5000` | Server port |
| `FLASK_DEBUG` | `false` | Enable Flask debug mode when `true` |

## Local Development & Testing

```bash
pip install -r requirements-dev.txt
python app.py
pytest tests/ -v
```
