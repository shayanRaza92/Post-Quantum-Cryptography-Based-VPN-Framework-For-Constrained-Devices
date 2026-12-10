"""
The dashboard backend. Started by ./run.sh as:  uvicorn --factory vpn.api.app:create_app
The VPN gateway runs inside this process (port 9000 or 9200 on every interface, per mode); the API itself listens on
127.0.0.1 only and is reached through the dashboard page.
"""
from __future__ import annotations

from contextlib import asynccontextmanager
from typing import Optional

from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse

from vpn.core.config.store import ConfigError
from vpn.devices.manager import DeviceError
from vpn.devices.provisioning import ProvisioningError
from vpn.gateway.server import GatewayError

from .auth import AuthError
from .routes import auth_routes, control, devices, events
from .state import AppOptions, AppState


def create_app(options: Optional[AppOptions] = None) -> FastAPI:
    st = AppState(options)

    @asynccontextmanager
    async def lifespan(app: FastAPI):
        st.startup()
        try:
            yield
        finally:
            st.shutdown()

    app = FastAPI(title="VPN Dashboard API", version="1.0", lifespan=lifespan, docs_url="/api/docs",
                  openapi_url="/api/openapi.json", redoc_url=None)
    app.state.vpn = st

    def handler(status: int):
        async def h(request: Request, exc: Exception):
            return JSONResponse({"detail": str(exc)}, status_code=getattr(exc, "status", status))
        return h

    app.add_exception_handler(AuthError, handler(400))
    app.add_exception_handler(ConfigError, handler(400))
    app.add_exception_handler(DeviceError, handler(409))
    app.add_exception_handler(ProvisioningError, handler(409))
    app.add_exception_handler(GatewayError, handler(409))
    app.add_exception_handler(KeyError, handler(404))
    app.add_exception_handler(ValueError, handler(400))
    app.add_exception_handler(RuntimeError, handler(409))

    @app.middleware("http")
    async def no_store(request: Request, call_next):
        response = await call_next(request)
        response.headers["Cache-Control"] = "no-store"
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["Referrer-Policy"] = "no-referrer"
        return response

    @app.get("/api/health")
    def health():
        return {"ok": True}

    for module in (auth_routes, control, devices, events):
        app.include_router(module.router)
    return app
