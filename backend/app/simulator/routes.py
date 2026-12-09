import threading

from fastapi import APIRouter, Depends, HTTPException, Query
from fastapi.responses import PlainTextResponse, Response

from app.auth.deps import require_roles
from app.models import User
from app.simulator import ablation, benchmark
from app.simulator.benchmark import BenchmarkConfigError
from app.simulator.cases import CaseFormatError, all_cases

router = APIRouter(prefix="/api/benchmark", tags=["benchmark"])
admin_only = require_roles("admin")

_run_lock = threading.Lock()
_latest: dict = {"report": None}
_latest_ablation: dict = {"report": None}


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
    except BenchmarkConfigError as exc:
        raise HTTPException(status_code=502, detail=str(exc))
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


@router.post("/ablation")
def run_ablation(quick: bool = Query(False, description="only 'full' vs 'no_semantic' (about 2 s instead of 20 s)"),
                 _: User = Depends(admin_only)):
    """Switch each defence layer off in turn and measure what breaks."""
    if not _run_lock.acquire(blocking=False):
        raise HTTPException(status_code=409, detail="A benchmark run is already in progress")
    try:
        report = ablation.run_ablation(quick=quick)
    except CaseFormatError as exc:
        raise HTTPException(status_code=422, detail=str(exc))
    except BenchmarkConfigError as exc:
        raise HTTPException(status_code=502, detail=str(exc))
    finally:
        _run_lock.release()
    _latest_ablation["report"] = report
    return report


@router.get("/ablation/latest")
def latest_ablation(_: User = Depends(admin_only)):
    if _latest_ablation["report"] is None:
        raise HTTPException(status_code=404, detail="No ablation has been run yet")
    return _latest_ablation["report"]


@router.get("/ablation/latest.md", response_class=PlainTextResponse)
def latest_ablation_markdown(_: User = Depends(admin_only)):
    if _latest_ablation["report"] is None:
        raise HTTPException(status_code=404, detail="No ablation has been run yet")
    return ablation.to_markdown(_latest_ablation["report"])
