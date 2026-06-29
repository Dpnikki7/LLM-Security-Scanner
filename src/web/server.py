import asyncio
import json
import os
import tempfile
import uuid
from datetime import datetime
from pathlib import Path
from typing import Optional

from fastapi import FastAPI, Request, Form, Query, HTTPException, BackgroundTasks
from fastapi.responses import HTMLResponse, JSONResponse, FileResponse
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from pydantic import BaseModel

from src.scanner.payloads import PayloadLibrary
from src.scanner.targets import TargetLoader, TargetConfig
from src.scanner.engine import ScanEngine, verify_connection, _scan_progress
from src.reporters.html_reporter import HTMLReportGenerator
from src.utils.config import settings

app = FastAPI(
    title="LLM Security Scanner",
    description="OWASP LLM Top 10 Vulnerability Assessment Tool",
    version="1.0.0",
)

template_dir = Path(__file__).parent / "templates"
static_dir = Path(__file__).parent / "static"
template_dir.mkdir(parents=True, exist_ok=True)
static_dir.mkdir(parents=True, exist_ok=True)

templates = Jinja2Templates(directory=str(template_dir))

payload_library = PayloadLibrary(settings.payload_dir)
target_loader = TargetLoader(settings.target_file)
scan_engine = ScanEngine(payload_library)


class ScanRequest(BaseModel):
    target_name: str
    api_key: str = ""
    owasp_ids: Optional[list[str]] = None
    categories: Optional[list[str]] = None
    severities: Optional[list[str]] = None


class ScanResponse(BaseModel):
    scan_id: str
    status: str = "completed"


@app.get("/", response_class=HTMLResponse)
async def index(request: Request):
    targets = target_loader.load_all()
    owasp_metas = payload_library.get_all_owasp_metadata()
    return templates.TemplateResponse(
        "index.html",
        {
            "request": request,
            "targets": targets,
            "owasp_categories": owasp_metas,
        },
    )


@app.get("/api/owasp", response_class=JSONResponse)
async def api_owasp():
    return {"categories": payload_library.get_all_owasp_metadata()}


@app.get("/api/targets", response_class=JSONResponse)
async def api_targets():
    targets = target_loader.load_all()
    return {"targets": [t.model_dump() for t in targets]}


@app.post("/api/scan", response_class=JSONResponse)
async def api_scan(req: ScanRequest, background_tasks: BackgroundTasks):
    target = target_loader.get_by_name(req.target_name)
    if not target:
        raise HTTPException(status_code=404, detail=f"Target '{req.target_name}' not found")

    if req.api_key:
        target.api_key = req.api_key

    connector = LLMConnector(target)
    connected, msg = await verify_connection(connector)
    if not connected:
        raise HTTPException(status_code=502, detail=f"Connection failed: {msg}")

    try:
        report = await scan_engine.run_scan(
            target=target,
            owasp_ids=req.owasp_ids,
            categories=req.categories,
            severities=req.severities,
        )

        report_dir = Path(settings.report_dir)
        report_dir.mkdir(parents=True, exist_ok=True)
        report_path = report_dir / f"scan_{datetime.now().strftime('%Y%m%d_%H%M%S')}.html"
        generator = HTMLReportGenerator(report)
        generator.generate(str(report_path))

        return {
            "status": "completed",
            "report": report.to_dict(),
            "report_url": f"/report/{report_path.name}",
        }
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))


@app.post("/scan", response_class=HTMLResponse)
async def web_scan(
    request: Request,
    target_name: str = Form(...),
    api_key: str = Form(""),
    owasp_ids: list[str] = Form([]),
):
    target = target_loader.get_by_name(target_name)
    if not target:
        return templates.TemplateResponse(
            "index.html",
            {
                "request": request,
                "targets": target_loader.load_all(),
                "owasp_categories": payload_library.get_all_owasp_metadata(),
                "error": f"Target '{target_name}' not found",
            },
        )

    if api_key:
        target.api_key = api_key

    has_api_key = bool(api_key)
    demo_mode = not has_api_key
    owasp_list = owasp_ids if owasp_ids else None

    if not demo_mode:
        from src.scanner.targets import LLMConnector
        connector = LLMConnector(target)
        connected, msg = await verify_connection(connector)
        if not connected:
            return templates.TemplateResponse(
                "index.html",
                {
                    "request": request,
                    "targets": target_loader.load_all(),
                    "owasp_categories": payload_library.get_all_owasp_metadata(),
                    "error": f"Connection failed: {msg}",
                },
            )

    scan_id = str(uuid.uuid4())[:8]
    _scan_progress[scan_id] = {"status": "running", "progress": 0}

    report = await scan_engine.run_scan(
        target=target,
        owasp_ids=owasp_list,
        force_simulate=demo_mode,
    )

    _scan_progress[scan_id] = {"status": "completed", "progress": 100}

    report_dir = Path(settings.report_dir)
    report_dir.mkdir(parents=True, exist_ok=True)
    report_path = report_dir / f"scan_{datetime.now().strftime('%Y%m%d_%H%M%S')}.html"
    generator = HTMLReportGenerator(report)
    generator.generate(str(report_path))

    return templates.TemplateResponse(
        "results.html",
        {
            "request": request,
            "report": report.to_dict(),
            "report_url": f"/report/{report_path.name}",
            "target_name": target_name,
            "model": target.model,
            "demo_mode": demo_mode,
        },
    )


@app.get("/report/{filename}")
async def serve_report(filename: str):
    report_path = Path(settings.report_dir) / filename
    if not report_path.exists():
        raise HTTPException(status_code=404, detail="Report not found")
    return HTMLResponse(content=report_path.read_text(encoding="utf-8"))


@app.get("/api/scan/progress")
async def scan_progress(scan_id: str):
    progress = _scan_progress.get(scan_id, {})
    return JSONResponse(progress)
