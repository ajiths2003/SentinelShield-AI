import asyncio
from contextlib import asynccontextmanager, suppress
import time
from fastapi import FastAPI, Request
from app.api.routes import persist_traffic_snapshot, router
from app.core.network import get_client_ip
from app.database.session import SessionLocal, init_db
from app.detection.engine import run_detection_cycle
from app.monitoring.collector import collector
from app.services.auth_service import ensure_bootstrap_admin


async def _snapshot_loop() -> None:
    while True:
        await asyncio.sleep(30)
        try:
            with SessionLocal() as db:
                persist_traffic_snapshot(db)
                run_detection_cycle(db, actor="system")
        except Exception:
            # Keep background collector alive if a transient DB error occurs
            pass


@asynccontextmanager
async def lifespan(_app: FastAPI):
    init_db()
    with SessionLocal() as db:
        ensure_bootstrap_admin(db)
    task = asyncio.create_task(_snapshot_loop())
    try:
        yield
    finally:
        task.cancel()
        with suppress(asyncio.CancelledError):
            await task


app = FastAPI(title="SentinelShield AI", version="0.3.0", lifespan=lifespan)


@app.middleware("http")
async def add_security_headers_and_record_traffic(request: Request, call_next):
    start = time.perf_counter()
    content_length = request.headers.get("content-length")
    try:
        bytes_in = int(content_length) if content_length else 0
    except ValueError:
        bytes_in = 0

    response = await call_next(request)
    duration_ms = (time.perf_counter() - start) * 1000.0

    response.headers.setdefault("X-Content-Type-Options", "nosniff")
    response.headers.setdefault("X-Frame-Options", "DENY")
    response.headers.setdefault("Referrer-Policy", "no-referrer")
    if request.url.path.startswith("/api/"):
        response.headers.setdefault("Cache-Control", "no-store")

    if collector.should_track(request.url.path):
        await asyncio.to_thread(
            collector.record,
            client_ip=get_client_ip(request),
            method=request.method,
            path=request.url.path,
            status_code=response.status_code,
            duration_ms=duration_ms,
            bytes_in=bytes_in,
        )
    return response


app.include_router(router)
