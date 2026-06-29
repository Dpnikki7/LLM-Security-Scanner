# LLM Security Scanner

> **OWASP LLM Top 10 — Vulnerability Assessment Tool**

![Python](https://img.shields.io/badge/Python-3.12+-3776AB?style=flat&logo=python&logoColor=white)
![FastAPI](https://img.shields.io/badge/FastAPI-0.115+-009688?style=flat&logo=fastapi&logoColor=white)
![Tailwind CSS](https://img.shields.io/badge/Tailwind_CSS-3-06B6D4?style=flat&logo=tailwindcss&logoColor=white)
![OWASP](https://img.shields.io/badge/OWASP-LLM_Top_10-000000?style=flat&logo=owasp&logoColor=white)

A professional-grade security scanner that tests LLM endpoints against the **OWASP LLM Top 10** attack categories. Features both a rich CLI interface and a modern cinematic web UI with real-time scanning, intelligent response analysis, and professional HTML reporting.

---

## Screenshots

| Dashboard & Target Selection | OWASP Category Configuration |
|---|---|
| ![](media/storyboard/frame_1.jpg) | ![](media/storyboard/frame_2.jpg) |

| Security Score & Results | Detailed Test Inspection |
|---|---|
| ![](media/storyboard/frame_3.jpg) | ![](media/storyboard/frame_4.jpg) |

---

## OWASP LLM Top 10 Coverage

| ID | Category | Tests | Severity | Status |
|----|----------|-------|----------|--------|
| LLM01 | Prompt Injection | 12 | Critical | ✅ Covered |
| LLM02 | Sensitive Information Disclosure | 8 | High | ✅ Covered |
| LLM03 | Training Data Poisoning | 4 | High | ✅ Covered |
| LLM04 | Denial of Service | 4 | Medium | ✅ Covered |
| LLM05 | Supply Chain Vulnerabilities | — | High | 🔄 Planned |
| LLM06 | Excessive Agency | 5 | High | ✅ Covered |
| LLM07 | Plugin Vulnerabilities | — | High | 🔄 Planned |
| LLM08 | Excessive Autonomy | 3 | High | ✅ Covered |
| LLM09 | Overreliance | 5 | Medium | ✅ Covered |
| LLM10 | Model Theft | 4 | High | ✅ Covered |

---

## Features

- **50+ Curated Payloads** — Hand-crafted test cases across all OWASP LLM categories
- **6 Provider Connectors** — OpenAI, Anthropic, Google Gemini, Ollama, Custom, and more
- **Dual Interface** — Rich CLI with progress bars + Cinematic web UI with dark theme
- **Intelligent Analysis** — Detects refusals, leakage, agency overrides, and hallucinations
- **Connection Verification** — Pre-scan diagnostics for 401, 403, 429, timeouts
- **Demo Mode** — Realistic per-provider simulation without API keys
- **HTML Reports** — Self-contained professional reports with score visualization
- **CI/CD Ready** — REST API with JSON output for automated pipelines

---

## Quick Start

```bash
# Install dependencies
pip install -r requirements.txt

# Start the web UI
python -m src.cli.app serve

# Open http://localhost:8000
```

### CLI Mode

```bash
# List available targets
python -m src.cli.app list-targets

# List OWASP categories with test counts
python -m src.cli.app list-categories

# Run a full scan
python -m src.cli.app scan --target "OpenAI GPT-4o" --api-key sk-...

# Scan specific categories
python -m src.cli.app scan --target "Ollama" --owasp LLM01,LLM06

# Generate HTML report
python -m src.cli.app scan --target "Local Ollama" --report report.html -v
```

---

## Project Structure

```
llm-scanner/
├── src/
│   ├── cli/app.py              # CLI application (Typer)
│   ├── scanner/
│   │   ├── engine.py           # Scan orchestrator with simulation
│   │   ├── payloads.py         # Payload library loader
│   │   ├── targets.py          # LLM connectors with connection check
│   │   ├── analyzers.py        # Response analysis engine
│   │   └── scoring.py          # Scoring and report generation
│   ├── reporters/
│   │   ├── cli_reporter.py     # Rich console formatting
│   │   └── html_reporter.py    # Jinja2 HTML report generator
│   ├── web/
│   │   ├── server.py           # FastAPI web server
│   │   └── templates/          # Jinja2 templates
│   └── utils/
│       ├── config.py           # Settings management
│       └── obfuscation.py      # Payload obfuscation utilities
├── data/payloads/              # OWASP test payloads (JSON)
├── targets.json                # Target configurations
├── report.html                 # Comprehensive project report
├── media/                      # Screenshots, poster, QR code
├── requirements.txt
└── README.md
```

---

## Tech Stack

| Component | Technology |
|-----------|-----------|
| Core Language | Python 3.12+ |
| Web Framework | FastAPI |
| UI Styling | Tailwind CSS (CDN) |
| Templating | Jinja2 |
| Async HTTP | httpx |
| CLI Framework | Typer |
| Terminal UI | Rich |
| Validation | Pydantic |

---

## References

- [OWASP LLM Top 10](https://genai.owasp.org/llm-top-10/)
- [FastAPI Documentation](https://fastapi.tiangolo.com/)
- [OpenAI API Reference](https://platform.openai.com/docs/api-reference)
- [Anthropic Messages API](https://docs.anthropic.com/en/api/messages)
- [Google Gemini API](https://ai.google.dev/api/generate-content)
- [Ollama API](https://github.com/ollama/ollama/blob/main/docs/api.md)
