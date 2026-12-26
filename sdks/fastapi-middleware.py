from __future__ import annotations

import asyncio
import time
from typing import Any, Awaitable, Callable

import httpx
from starlette.middleware.base import BaseHTTPMiddleware
from starlette.requests import Request
from starlette.responses import Response


class PulseLogMiddleware(BaseHTTPMiddleware):
    def __init__(
        self,
        app: Any,
        *,
        pulselog_url: str,
        api_key: str,
        service: str,
        env: str = "prod",
        batch_size: int = 50,
        flush_interval_sec: float = 2.0,
        max_queue_size: int = 500,
        timeout_sec: float = 0.8,
    ) -> None:
        super().__init__(app)
        self._endpoint = f"{pulselog_url.rstrip('/')}/api/v1/ingest"
        self._api_key = api_key
        self._service = service
        self._env = env
        self._batch_size = max(1, batch_size)
        self._flush_interval = max(0.2, flush_interval_sec)
        self._timeout = max(0.1, timeout_sec)
        self._queue: asyncio.Queue[dict[str, Any]] = asyncio.Queue(
            maxsize=max(self._batch_size, max_queue_size)
        )
        self._worker_task: asyncio.Task[None] | None = None

    def _ensure_worker(self) -> None:
        if self._worker_task is None or self._worker_task.done():
            self._worker_task = asyncio.create_task(self._flush_loop())

    async def _flush_loop(self) -> None:
        async with httpx.AsyncClient(timeout=self._timeout) as client:
            while True:
                batch: list[dict[str, Any]] = []
                try:
                    first = await asyncio.wait_for(
                        self._queue.get(), timeout=self._flush_interval
                    )
                    batch.append(first)
                except asyncio.TimeoutError:
                    continue

                deadline = time.monotonic() + self._flush_interval
                while len(batch) < self._batch_size:
                    remaining = deadline - time.monotonic()
                    if remaining <= 0:
                        break
                    try:
                        batch.append(
                            await asyncio.wait_for(
                                self._queue.get(), timeout=remaining
                            )
                        )
                    except asyncio.TimeoutError:
                        break

                try:
                    await client.post(
                        self._endpoint,
                        headers={
                            "Content-Type": "application/json",
                            "X-API-Key": self._api_key,
                        },
                        json={"events": batch},
                    )
                except Exception:
                    # Drop safely so observability never degrades the API.
                    pass

    def _enqueue(self, event: dict[str, Any]) -> None:
        self._ensure_worker()
        try:
            self._queue.put_nowait(event)
        except asyncio.QueueFull:
            pass

    async def dispatch(
        self, request: Request, call_next: Callable[[Request], Awaitable[Response]]
    ) -> Response:
        start = time.perf_counter()
        client_ip = request.client.host if request.client else None
        trace_id = request.headers.get("x-request-id") or request.headers.get(
            "x-trace-id"
        )

        try:
            response = await call_next(request)
        except Exception as exc:
            latency_ms = round((time.perf_counter() - start) * 1000.0, 2)
            self._enqueue(
                {
                    "ts_ms": int(time.time() * 1000),
                    "service": self._service,
                    "env": self._env,
                    "level": "ERROR",
                    "method": request.method,
                    "path": request.url.path,
                    "status_code": 500,
                    "latency_ms": latency_ms,
                    "trace_id": trace_id,
                    "ip": client_ip,
                    "message": f"Unhandled exception: {type(exc).__name__}: {exc}",
                }
            )
            raise

        latency_ms = round((time.perf_counter() - start) * 1000.0, 2)
        level = (
            "ERROR"
            if response.status_code >= 500
            else "WARN"
            if response.status_code >= 400
            else "INFO"
        )
        self._enqueue(
            {
                "ts_ms": int(time.time() * 1000),
                "service": self._service,
                "env": self._env,
                "level": level,
                "method": request.method,
                "path": request.url.path,
                "status_code": response.status_code,
                "latency_ms": latency_ms,
                "trace_id": trace_id,
                "ip": client_ip,
                "message": f"{request.method} {request.url.path} -> {response.status_code}",
            }
        )
        return response
