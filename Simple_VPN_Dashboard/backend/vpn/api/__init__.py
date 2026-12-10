"""HTTP API and WebSocket of the dashboard (FastAPI). No cryptography happens here: the API only calls
the gateway, device and benchmark modules, and never returns key material (fingerprints only)."""
