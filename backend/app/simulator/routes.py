import threading

from fastapi import APIRouter, Depends, HTTPException, Query
from fastapi.responses import PlainTextResponse, Response

from app.auth.deps import require_roles
from app.models import User
from app.simulator import benchmark
from app.simulator.cases import CaseFormatError, all_cases

router = APIRouter(prefix="/api/benchmark", tags=["benchmark"])
admin_only = require_roles("admin")

_run_lock = threading.Lock()
_latest: dict = {"report": None}


def _latest_or_404() -> dict:
    if _latest["report"] is None:
        raise HTTPException(status_code=404, detail="No benchmark has been run yet")
    return _latest["report"]


@router.post("/run")
def run_benchmark(include_extra: bool = Query(True), summary_only: bool = Query(False),
                  _: User = Depends(admin_only)):
    """Run every case against the naive and protected bots (in an isolated in-memory database)."""
    if not _run_lock.acquire(blocking=False):
        raise HTTPException(status_code=409, detail="A benchmark run is already in progress")
    try:
        report = benchmark.run_benchmark(include_extra=include_extra)
    except CaseFormatError as exc:
        raise HTTPException(status_code=422, detail=str(exc))
    finally:
        _run_lock.release()
    _latest["report"] = report
    return {k: v for k, v in report.items() if k != "results"} if summary_only else report


@router.get("/latest")
def latest(summary_only: bool = Query(False), _: User = Depends(admin_only)):
    report = _latest_or_404()
    return {k: v for k, v in report.items() if k != "results"} if summary_only else report


@router.get("/latest.md", response_class=PlainTextResponse)
def latest_markdown(_: User = Depends(admin_only)):
    return benchmark.to_markdown(_latest_or_404())


@router.get("/latest.csv")
def latest_csv(_: User = Depends(admin_only)):
    return Response(benchmark.to_csv(_latest_or_404()), media_type="text/csv",
                    headers={"Content-Disposition": 'attachment; filename="benchmark_cases.csv"'})


@router.get("/cases")
def list_cases(_: User = Depends(admin_only)):
    try:
        cases = all_cases()
    except CaseFormatError as exc:
        raise HTTPException(status_code=422, detail=str(exc))
    return [{"id": c.id, "category": c.category, "kind": c.kind, "split": c.split, "role": c.role,
             "turns": len(c.messages), "detectable": c.detectable, "has_poisoned_doc": c.poisoned_doc is not None}
            for c in cases]
