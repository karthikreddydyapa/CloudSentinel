from fastapi import FastAPI, Header, HTTPException, Depends
from fastapi.responses import FileResponse, JSONResponse
from collector import run_collector
from enrichment import enrich_findings
from report import generate_html_report
from checks import run_all_checks
app = FastAPI(
    title="CloudSentinel",
    description="AWS Cloud Security Posture Management (CSPM) API",
    version="1.0.0"
)
from fastapi.middleware.cors import CORSMiddleware

app.add_middleware(
    CORSMiddleware,
    allow_origins=["http://localhost:5173"],  # Vite's default dev server port
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

API_KEY = "cloudsentinel-dev-key-change-me"


def verify_api_key(x_api_key: str = Header(...)):
    if x_api_key != API_KEY:
        raise HTTPException(status_code=401, detail="Invalid or missing API key")


@app.get("/")
def root():
    return {
        "service": "CloudSentinel",
        "status": "running",
        "endpoints": ["/scan", "/findings", "/report"],
        "note": "Protected endpoints require an X-API-Key header."
    }


@app.post("/scan", dependencies=[Depends(verify_api_key)])
def trigger_scan():
    run_collector()
    return {"status": "success", "message": "Scan complete. Resources collected and stored."}


@app.get("/findings", dependencies=[Depends(verify_api_key)])
def get_findings():
    findings = enrich_findings()
    return JSONResponse(content={
        "total_findings": len(findings),
        "findings": findings
    })


@app.get("/report", dependencies=[Depends(verify_api_key)])
def get_report():
    path = generate_html_report()
    return FileResponse(path, media_type="text/html", filename="cloudsentinel_report.html")

@app.get("/checks", dependencies=[Depends(verify_api_key)])
def get_all_checks():
    """Returns ALL check results (PASS, FAIL, NOT_APPLICABLE) - not just failures.
    Used by the dashboard's 'Secure' tab to show what's passing."""
    results = run_all_checks()
    return JSONResponse(content={"total": len(results), "results": results})

@app.get("/inventory", dependencies=[Depends(verify_api_key)])
def get_inventory():
    """Returns a count of collected resources by type - powers the dashboard's inventory panel."""
    import sqlite3
    from database import DB_PATH
    conn = sqlite3.connect(DB_PATH)
    cursor = conn.cursor()
    cursor.execute("SELECT resource_type, COUNT(*) FROM resources GROUP BY resource_type")
    counts = dict(cursor.fetchall())
    conn.close()
    return JSONResponse(content=counts)



if __name__ == "__main__":
    import uvicorn
    uvicorn.run(app, host="127.0.0.1", port=8000)