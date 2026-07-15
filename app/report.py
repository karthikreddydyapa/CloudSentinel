from datetime import datetime
from enrichment import enrich_findings

HTML_TEMPLATE = """<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<title>CloudSentinel Security Report</title>
<style>
    body {{ font-family: 'Segoe UI', Arial, sans-serif; background: #0f1117; color: #e0e0e0; margin: 0; padding: 40px; }}
    h1 {{ color: #ffffff; }}
    .meta {{ color: #999; margin-bottom: 30px; }}
    .summary {{ display: flex; gap: 20px; margin-bottom: 40px; }}
    .summary-card {{ background: #1a1d27; border-radius: 8px; padding: 20px; flex: 1; text-align: center; }}
    .summary-card .count {{ font-size: 32px; font-weight: bold; }}
    .critical {{ color: #ff4d4d; }}
    .high {{ color: #ff9800; }}
    .medium {{ color: #ffd700; }}
    .low {{ color: #4caf50; }}
    .finding {{ background: #1a1d27; border-left: 5px solid #ff4d4d; border-radius: 6px; padding: 20px; margin-bottom: 20px; }}
    .finding.HIGH {{ border-left-color: #ff9800; }}
    .finding.MEDIUM {{ border-left-color: #ffd700; }}
    .finding.LOW {{ border-left-color: #4caf50; }}
    .finding-title {{ font-size: 18px; font-weight: bold; color: #fff; }}
    .badge {{ display: inline-block; padding: 3px 10px; border-radius: 4px; font-size: 12px; font-weight: bold; margin-left: 10px; }}
    .badge.CRITICAL {{ background: #ff4d4d; color: #fff; }}
    .badge.HIGH {{ background: #ff9800; color: #fff; }}
    .badge.MEDIUM {{ background: #ffd700; color: #000; }}
    .badge.LOW {{ background: #4caf50; color: #fff; }}
    .section-label {{ color: #888; text-transform: uppercase; font-size: 11px; margin-top: 15px; margin-bottom: 4px; letter-spacing: 1px; }}
    pre {{ background: #0f1117; padding: 12px; border-radius: 4px; overflow-x: auto; color: #7ee787; }}
    a {{ color: #58a6ff; }}
</style>
</head>
<body>
    <h1>CloudSentinel Security Report</h1>
    <div class="meta">Generated: {generated_at} | Total findings: {total_findings}</div>

    <div class="summary">
        <div class="summary-card"><div class="count critical">{critical_count}</div>Critical</div>
        <div class="summary-card"><div class="count high">{high_count}</div>High</div>
        <div class="summary-card"><div class="count medium">{medium_count}</div>Medium</div>
        <div class="summary-card"><div class="count low">{low_count}</div>Low</div>
    </div>

    {findings_html}
</body>
</html>
"""

FINDING_TEMPLATE = """
<div class="finding {severity}">
    <span class="finding-title">{title} — "{resource_id}"</span>
    <span class="badge {severity}">{severity}</span>
    <div class="section-label">Risk Score</div>{risk_score}/100 &nbsp; | &nbsp; CIS Control: {check_id}
    <div class="section-label">Why it matters</div>{why_it_matters}
    <div class="section-label">Attacker impact</div>{attacker_impact}
    <div class="section-label">MITRE ATT&CK</div>{mitre}
    <div class="section-label">Remediation</div><pre>{remediation}</pre>
    <div class="section-label">Reference</div><a href="{reference}" target="_blank">{reference}</a>
</div>
"""


def generate_html_report(output_path="cloudsentinel_report.html"):
    findings = enrich_findings()

    findings_html = ""
    for f in findings:
        findings_html += FINDING_TEMPLATE.format(**f)

    counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}
    for f in findings:
        counts[f["severity"]] += 1

    html = HTML_TEMPLATE.format(
        generated_at=datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        total_findings=len(findings),
        critical_count=counts["CRITICAL"],
        high_count=counts["HIGH"],
        medium_count=counts["MEDIUM"],
        low_count=counts["LOW"],
        findings_html=findings_html if findings_html else "<p>No findings — all checks passed.</p>"
    )

    with open(output_path, "w", encoding="utf-8") as f:
        f.write(html)

    print(f"Report generated: {output_path}")
    return output_path


if __name__ == "__main__":
    generate_html_report()