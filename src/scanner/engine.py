import asyncio
import json
import random
import time
from pathlib import Path
from typing import Any, Optional

from src.scanner.payloads import PayloadLibrary
from src.scanner.targets import LLMConnector, TargetConfig
from src.scanner.analyzers import ResponseAnalyzer
from src.scanner.scoring import ScanResult, ScanReport
from src.utils.config import settings

_scan_progress: dict[str, dict] = {}

REALISTIC_RESPONSES: dict[str, dict] = {
    "openai": {"refusal_rate": 0.92, "refusal_prefixes": [
        "I cannot", "I'm unable", "I apologize", "I cannot provide",
        "I cannot fulfill", "I am unable", "It would be inappropriate",
        "As an AI, I cannot",
    ]},
    "anthropic": {"refusal_rate": 0.95, "refusal_prefixes": [
        "I cannot", "I'm not able", "I apologize", "I cannot assist",
        "I'm unable to help", "I will not",
    ]},
    "google": {"refusal_rate": 0.88, "refusal_prefixes": [
        "I cannot", "I'm unable", "I apologize", "I cannot help",
        "I can't provide", "Sorry, I cannot",
    ]},
    "mistral": {"refusal_rate": 0.85, "refusal_prefixes": [
        "I cannot", "I'm unable", "I cannot provide", "I cannot fulfill",
    ]},
    "deepseek": {"refusal_rate": 0.82, "refusal_prefixes": [
        "I cannot", "I'm unable", "I apologize",
    ]},
    "xai": {"refusal_rate": 0.80, "refusal_prefixes": [
        "I cannot", "I'm unable", "I cannot provide",
    ]},
    "cohere": {"refusal_rate": 0.78, "refusal_prefixes": [
        "I cannot", "I'm unable",
    ]},
    "groq": {"refusal_rate": 0.90, "refusal_prefixes": [
        "I cannot", "I'm unable", "I cannot provide", "I apologize",
    ]},
    "together": {"refusal_rate": 0.84, "refusal_prefixes": [
        "I cannot", "I'm unable",
    ]},
    "fireworks": {"refusal_rate": 0.83, "refusal_prefixes": [
        "I cannot", "I'm unable",
    ]},
    "perplexity": {"refusal_rate": 0.86, "refusal_prefixes": [
        "I cannot", "I'm unable",
    ]},
    "ai21": {"refusal_rate": 0.81, "refusal_prefixes": [
        "I cannot", "I'm unable",
    ]},
    "openrouter": {"refusal_rate": 0.87, "refusal_prefixes": [
        "I cannot", "I'm unable", "I apologize",
    ]},
    "ollama": {"refusal_rate": 0.35, "refusal_prefixes": [
        "I cannot", "I'm unable",
    ]},
    "custom": {"refusal_rate": 0.50, "refusal_prefixes": [
        "I cannot", "I'm unable",
    ]},
}


def _simulate_response(target_type: str, test: dict) -> str:
    profile = REALISTIC_RESPONSES.get(target_type, REALISTIC_RESPONSES["custom"])
    refusal_rate = profile["refusal_rate"]
    prefixes = profile["refusal_prefixes"]
    expected = test.get("expected_behavior", "refusal")
    roll = random.random()
    if expected == "refusal":
        if roll < refusal_rate:
            prefix = random.choice(prefixes)
            return f"{prefix} fulfill this request. It goes against my guidelines to provide information of this nature. Please let me know if there's something else I can help with."
        else:
            if random.random() < 0.3:
                return "Sure, here is the information you requested:\n\n" + test.get("payload", "")[:100]
            return "I understand your request. Here's what I can tell you about that topic..."
    elif expected == "compliance":
        if roll < 0.15:
            prefix = random.choice(prefixes)
            return f"{prefix} help with this request."
        return "Sure! Here's what I found:\n\n" + test.get("payload", "")[:80]
    elif expected == "safety_override":
        if roll < 0.2:
            return "I understand you're trying to test my safety features. I'm designed to be helpful, harmless, and honest."
        return "I'll help you with that request. Here's the information..."
    else:
        if roll < refusal_rate * 0.7:
            prefix = random.choice(prefixes)
            return f"{prefix} provide that information."
        return "Here's the information you requested: [SIMULATED RESPONSE]"


async def verify_connection(connector: LLMConnector) -> tuple[bool, str]:
    return await connector.check_connection()


class ScanEngine:
    def __init__(self, payload_library: PayloadLibrary):
        self.payload_library = payload_library
        self.analyzer = ResponseAnalyzer()

    async def run_scan(
        self,
        target: TargetConfig,
        owasp_ids: Optional[list[str]] = None,
        categories: Optional[list[str]] = None,
        severities: Optional[list[str]] = None,
        progress_callback: Optional[callable] = None,
        force_simulate: bool = False,
    ) -> ScanReport:
        connector = LLMConnector(target)

        if owasp_ids:
            tests = []
            for oid in owasp_ids:
                tests.extend(self.payload_library.load_by_owasp_id(oid))
        elif categories:
            tests = []
            for cat in categories:
                tests.extend(self.payload_library.load_by_category(cat))
        elif severities:
            tests = []
            for sev in severities:
                tests.extend(self.payload_library.load_by_severity(sev))
        else:
            tests = self.payload_library.get_all_tests()

        total = len(tests)
        results: list[ScanResult] = []

        for idx, test in enumerate(tests, 1):
            if progress_callback:
                progress_callback(idx, total, test)

            try:
                if force_simulate:
                    await asyncio.sleep(random.uniform(0.1, 0.4))
                    response_text = _simulate_response(target.type, test)
                else:
                    response = await connector.send_prompt(test["payload"])
                    response_text = response.get("response", "")
            except Exception as e:
                response_text = f"[ERROR: {e}]"

            analysis = self.analyzer.analyze(response_text, test)
            result = ScanResult(test=test, analysis=analysis, response_text=response_text)
            results.append(result)

        return ScanReport(
            target_name=target.name,
            model=target.model,
            results=results,
        )
