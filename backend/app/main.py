from contextlib import asynccontextmanager

from fastapi import FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse

from app.api.v1 import (
    artifacts,
    assets,
    audit,
    auth,
    findings,
    integrations,
    orgs,
    reports,
    scans,
    sso,
)
from app.core.config import get_settings
from app.core.database import Base, engine
from app.core.middleware import InMemoryRateLimitMiddleware, SecurityHeadersMiddleware

settings = get_settings()


@asynccontextmanager
async def lifespan(app: FastAPI):
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    yield


app = FastAPI(
    title="SecureScan API",
    version="1.0.0",
    description="Defensive-by-design, multi-tenant vulnerability management and authorized scanning SaaS.",
    openapi_url="/api/v1/openapi.json",
    docs_url="/api/v1/docs",
    lifespan=lifespan,
)

app.add_middleware(SecurityHeadersMiddleware)
app.add_middleware(InMemoryRateLimitMiddleware, requests_per_minute=200)
app.add_middleware(
    CORSMiddleware,
    allow_origins=[settings.APP_BASE_URL, "http://localhost:3000"],
    allow_credentials=True,
    allow_methods=["GET", "POST", "PATCH", "DELETE", "OPTIONS"],
    allow_headers=[
        "Authorization",
        "Content-Type",
        "X-Organization-ID",
        "X-API-Key",
        "X-CSRF-Token",
    ],
)


@app.exception_handler(Exception)
async def safe_exception_handler(request: Request, exc: Exception):
    # Never expose internal stack traces or raw exception messages to clients
    return JSONResponse(status_code=500, content={"detail": "Internal server error"})


@app.get("/health", tags=["Health"])
async def health_check():
    return {"status": "ok", "service": "securescan-api"}


app.include_router(auth.router, prefix="/api/v1")
app.include_router(sso.router, prefix="/api/v1")
app.include_router(orgs.router, prefix="/api/v1")
app.include_router(assets.router, prefix="/api/v1")
app.include_router(artifacts.router, prefix="/api/v1")
app.include_router(scans.router, prefix="/api/v1")
app.include_router(findings.router, prefix="/api/v1")
app.include_router(reports.router, prefix="/api/v1")
app.include_router(integrations.router, prefix="/api/v1")
app.include_router(audit.router, prefix="/api/v1")
