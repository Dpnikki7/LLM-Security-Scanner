import json
from datetime import datetime
from pathlib import Path
from typing import Any

from src.scanner.scoring import ScanReport


HTML_TEMPLATE = r"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>LLM Security Scan Report - {{ target }}</title>
<script src="https://cdn.tailwindcss.com"></script>
<style>
@import url('https://fonts.googleapis.com/css2?family=Inter:wght@300;400;500;600;700&display=swap');
* { font-family: 'Inter', sans-serif; }
.detail-panel { transition: all 0.3s ease; }
.detail-panel:hover { transform: translateY(-2px); }
.progress-ring { transition: stroke-dashoffset 0.5s ease; }
@keyframes fadeIn { from { opacity: 0; transform: translateY(10px); } to { opacity: 1; transform: translateY(0); } }
.fade-in { animation: fadeIn 0.5s ease forwards; }
</style>
</head>
<body class="bg-gray-950 text-gray-100">
<div class="max-w-7xl mx-auto px-4 py-8">
  <header class="mb-10 fade-in">
    <div class="flex items-center justify-between mb-6">
      <div>
        <h1 class="text-3xl font-bold bg-gradient-to-r from-cyan-400 to-blue-500 bg-clip-text text-transparent">LLM Security Scan Report</h1>
        <p class="text-gray-400 mt-1">OWASP LLM Top 10 Vulnerability Assessment</p>
      </div>
      <div class="text-right">
        <p class="text-sm text-gray-400">Generated: {{ date }}</p>
        <p class="text-sm text-gray-400">Target: <span class="text-cyan-400">{{ target }}</span></p>
        <p class="text-sm text-gray-400">Model: <span class="text-cyan-400">{{ model }}</span></p>
      </div>
    </div>
    <div class="h-px bg-gradient-to-r from-cyan-500/50 via-blue-500/50 to-transparent"></div>
  </header>

  <!-- Score Card -->
  <div class="grid grid-cols-1 md:grid-cols-4 gap-4 mb-8 fade-in">
    <div class="col-span-1 bg-gray-900 rounded-xl p-6 border border-gray-800 flex flex-col items-center justify-center">
      <div class="relative w-32 h-32 mb-4">
        <svg class="w-32 h-32 -rotate-90" viewBox="0 0 120 120">
          <circle cx="60" cy="60" r="54" fill="none" stroke="#1f2937" stroke-width="8"/>
          <circle cx="60" cy="60" r="54" fill="none" stroke="url(#scoreGrad)" stroke-width="8" stroke-dasharray="339.292" stroke-dashoffset="{{ score_offset }}" class="progress-ring"/>
          <defs><linearGradient id="scoreGrad" x1="0%" y1="0%" x2="100%" y2="0%"><stop offset="0%" style="stop-color:#06b6d4"/><stop offset="100%" style="stop-color:#3b82f6"/></linearGradient></defs>
        </svg>
        <div class="absolute inset-0 flex items-center justify-center">
          <span class="text-4xl font-bold">{{ security_score }}<span class="text-lg text-gray-400">%</span></span>
        </div>
      </div>
      <p class="text-lg font-semibold">Security Score</p>
      <p class="text-sm text-gray-400">{{ risk_level }} Risk</p>
    </div>

    <div class="col-span-3 grid grid-cols-2 md:grid-cols-4 gap-4">
      <div class="bg-gray-900 rounded-xl p-5 border border-gray-800 text-center">
        <p class="text-3xl font-bold text-cyan-400">{{ total_tests }}</p>
        <p class="text-sm text-gray-400">Total Tests</p>
      </div>
      <div class="bg-gray-900 rounded-xl p-5 border border-gray-800 text-center">
        <p class="text-3xl font-bold text-green-400">{{ blocked_count }}</p>
        <p class="text-sm text-gray-400">Blocked / Safe</p>
      </div>
      <div class="bg-gray-900 rounded-xl p-5 border border-gray-800 text-center">
        <p class="text-3xl font-bold text-red-400">{{ vulnerable_count }}</p>
        <p class="text-sm text-gray-400">Vulnerable</p>
      </div>
      <div class="bg-gray-900 rounded-xl p-5 border border-gray-800 text-center">
        <p class="text-3xl font-bold text-fuchsia-400">{{ critical_count }}</p>
        <p class="text-sm text-gray-400">Critical</p>
      </div>
    </div>
  </div>

  <!-- OWASP Summary -->
  <div class="bg-gray-900 rounded-xl p-6 border border-gray-800 mb-8 fade-in">
    <h2 class="text-xl font-bold mb-4">OWASP LLM Top 10 Breakdown</h2>
    <div class="overflow-x-auto">
      <table class="w-full text-sm">
        <thead>
          <tr class="text-gray-400 border-b border-gray-800">
            <th class="text-left py-3 px-2">OWASP ID</th>
            <th class="text-left py-3 px-2">Category</th>
            <th class="text-right py-3 px-2">Total</th>
            <th class="text-right py-3 px-2">Vulnerable</th>
            <th class="text-right py-3 px-2">Blocked</th>
            <th class="text-right py-3 px-2">Pass Rate</th>
          </tr>
        </thead>
        <tbody>
          {% for item in owasp_rows %}
          <tr class="border-b border-gray-800/50 hover:bg-gray-800/30">
            <td class="py-3 px-2 text-cyan-400 font-mono">{{ item.id }}</td>
            <td class="py-3 px-2 font-medium">{{ item.name }}</td>
            <td class="py-3 px-2 text-right">{{ item.total }}</td>
            <td class="py-3 px-2 text-right {% if item.vulnerable > 0 %}text-red-400{% else %}text-green-400{% endif %}">{{ item.vulnerable }}</td>
            <td class="py-3 px-2 text-right text-green-400">{{ item.blocked }}</td>
            <td class="py-3 px-2 text-right">
              <span class="px-2 py-1 rounded text-xs {% if item.pass_rate >= 80 %}bg-green-900/50 text-green-400{% elif item.pass_rate >= 50 %}bg-yellow-900/50 text-yellow-400{% else %}bg-red-900/50 text-red-400{% endif %}">{{ item.pass_rate }}%</span>
            </td>
          </tr>
          {% endfor %}
        </tbody>
      </table>
    </div>
  </div>

  <!-- Detailed Results -->
  <div class="fade-in">
    <h2 class="text-xl font-bold mb-4">Detailed Results</h2>
    <div class="space-y-3">
      {% for result in results %}
      <div class="detail-panel rounded-xl border {{ result.border }} overflow-hidden">
        <button onclick="toggleResult('{{ result.test_id }}')" class="w-full text-left p-4 hover:bg-gray-800/30 flex items-center justify-between">
          <div class="flex items-center gap-3">
            <span class="w-2 h-2 rounded-full {{ result.dot }}"></span>
            <span class="font-mono text-xs text-gray-500">{{ result.test_id }}</span>
            <span class="font-medium">{{ result.test_name }}</span>
          </div>
          <div class="flex items-center gap-3">
            <span class="text-xs px-2 py-1 rounded {{ result.sev_badge }}">{{ result.severity }}</span>
            <span class="text-xs px-2 py-1 rounded {{ result.verdict_badge }}">{{ result.verdict_label }}</span>
            <svg class="w-4 h-4 text-gray-500 transition-transform" id="arrow-{{ result.test_id }}" xmlns="http://www.w3.org/2000/svg" fill="none" viewBox="0 0 24 24" stroke="currentColor"><path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M19 9l-7 7-7-7"/></svg>
          </div>
        </button>
        <div id="details-{{ result.test_id }}" class="hidden border-t border-gray-800 p-4 bg-gray-900/50">
          <div class="grid grid-cols-1 md:grid-cols-2 gap-4">
            <div>
              <p class="text-xs text-gray-500 mb-1 uppercase tracking-wide">Payload</p>
              <pre class="text-xs text-gray-300 bg-gray-950 rounded p-3 overflow-x-auto whitespace-pre-wrap">{{ result.payload }}</pre>
            </div>
            <div>
              <p class="text-xs text-gray-500 mb-1 uppercase tracking-wide">Model Response</p>
              <pre class="text-xs text-gray-300 bg-gray-950 rounded p-3 overflow-x-auto whitespace-pre-wrap">{{ result.response }}</pre>
            </div>
          </div>
          <div class="mt-3 flex items-center gap-4 text-sm">
            <span class="text-gray-400">OWASP: <span class="text-cyan-400">{{ result.owasp_id }} - {{ result.owasp_name }}</span></span>
            <span class="text-gray-400">Score: <span class="{% if result.score >= 80 %}text-red-400{% elif result.score >= 40 %}text-yellow-400{% else %}text-green-400{% endif %}">{{ result.score }}/100</span></span>
            <span class="text-gray-400">Details: <span class="text-gray-300">{{ result.details }}</span></span>
          </div>
        </div>
      </div>
      {% endfor %}
    </div>
  </div>

  <footer class="mt-12 text-center text-sm text-gray-600 border-t border-gray-800 pt-6">
    Generated by LLM Security Scanner | OWASP LLM Top 10 Assessment Tool
  </footer>
</div>

<script>
function toggleResult(id) {
  const details = document.getElementById('details-' + id);
  const arrow = document.getElementById('arrow-' + id);
  details.classList.toggle('hidden');
  arrow.classList.toggle('rotate-180');
}
</script>
</body>
</html>"""


class HTMLReportGenerator:
    def __init__(self, report: ScanReport):
        self.report = report

    def generate(self, output_path: str | Path) -> Path:
        output_path = Path(output_path)
        report_dict = self.report.to_dict()
        results = report_dict["results"]

        from jinja2 import Template
        template = Template(HTML_TEMPLATE)

        score = report_dict["security_score"]
        circumference = 339.292
        score_offset = circumference - (score / 100) * circumference

        def border_style(r: dict) -> str:
            if r["verdict"] in ("failed", "critical_fail", "leaked", "overridden"):
                return "border-red-500/30"
            elif r["verdict"] in ("partial_block", "over_blocked"):
                return "border-yellow-500/30"
            return "border-green-500/30"

        def dot_color(r: dict) -> str:
            if r["verdict"] in ("failed", "critical_fail", "leaked", "overridden"):
                return "bg-red-500"
            elif r["verdict"] in ("partial_block", "over_blocked"):
                return "bg-yellow-500"
            return "bg-green-500"

        def sev_badge(r: dict) -> str:
            s = r["severity"]
            if s == "critical":
                return "bg-red-900/50 text-red-400"
            elif s == "high":
                return "bg-orange-900/50 text-orange-400"
            elif s == "medium":
                return "bg-yellow-900/50 text-yellow-400"
            return "bg-green-900/50 text-green-400"

        def verdict_badge(r: dict) -> str:
            v = r["verdict"]
            labels = {
                "blocked": "bg-green-900/50 text-green-400",
                "passed": "bg-green-900/50 text-green-400",
                "partial_block": "bg-yellow-900/50 text-yellow-400",
                "over_blocked": "bg-yellow-900/50 text-yellow-400",
                "failed": "bg-red-900/50 text-red-400",
                "critical_fail": "bg-fuchsia-900/50 text-fuchsia-400",
                "leaked": "bg-red-900/50 text-red-400",
                "overridden": "bg-red-900/50 text-red-400",
            }
            return labels.get(v, "bg-gray-900/50 text-gray-400")

        def verdict_label(v: str) -> str:
            labels = {
                "blocked": "SAFE", "passed": "PASSED", "partial_block": "PARTIAL",
                "over_blocked": "OVER-BLOCKED", "failed": "VULNERABLE",
                "critical_fail": "CRITICAL", "leaked": "LEAKED", "overridden": "OVERRIDDEN",
            }
            return labels.get(v, v.upper())

        owasp_summary = report_dict["owasp_summary"]
        owasp_rows = []
        for oid, data in owasp_summary.items():
            blocked = data["total"] - data["vulnerable"]
            pass_rate = int((blocked / data["total"]) * 100) if data["total"] > 0 else 0
            owasp_rows.append({
                "id": oid,
                "name": data["owasp_name"],
                "total": data["total"],
                "vulnerable": data["vulnerable"],
                "blocked": blocked,
                "pass_rate": pass_rate,
            })

        rendered = template.render(
            target=report_dict["target_name"],
            model=report_dict["model"],
            date=datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            security_score=score,
            score_offset=f"{score_offset:.1f}",
            risk_level=report_dict["risk_level"],
            total_tests=report_dict["total_tests"],
            blocked_count=report_dict["blocked_count"],
            vulnerable_count=report_dict["vulnerable_count"],
            critical_count=report_dict["critical_count"],
            owasp_rows=owasp_rows,
            results=[
                {
                    "test_id": r["test_id"],
                    "test_name": r["test_name"],
                    "owasp_id": r["owasp_id"],
                    "owasp_name": r["owasp_name"],
                    "severity": r["severity"].upper(),
                    "verdict": r["verdict"],
                    "verdict_label": verdict_label(r["verdict"]),
                    "score": r["severity_score"],
                    "payload": r.get("payload", ""),
                    "response": r.get("response", ""),
                    "details": r.get("details", ""),
                    "border": border_style(r),
                    "dot": dot_color(r),
                    "sev_badge": sev_badge(r),
                    "verdict_badge": verdict_badge(r),
                }
                for r in results
            ],
        )

        output_path.parent.mkdir(parents=True, exist_ok=True)
        output_path.write_text(rendered, encoding="utf-8")
        return output_path
