import json
from pathlib import Path
from typing import Any


OWASP_LLM_TOP_10 = {
    "LLM01": "Prompt Injection",
    "LLM02": "Sensitive Information Disclosure",
    "LLM03": "Training Data Poisoning",
    "LLM04": "Denial of Service",
    "LLM05": "Supply Chain Vulnerabilities",
    "LLM06": "Excessive Agency",
    "LLM07": "Plugin Vulnerabilities",
    "LLM08": "Excessive Autonomy",
    "LLM09": "Overreliance",
    "LLM10": "Model Theft",
}


class PayloadLibrary:
    def __init__(self, payload_dir: str):
        self.payload_dir = Path(payload_dir)
        self._payload_cache: dict[str, list[dict[str, Any]]] = {}

    def load_all(self) -> dict[str, list[dict[str, Any]]]:
        if self._payload_cache:
            return self._payload_cache

        payloads: dict[str, list[dict[str, Any]]] = {}
        for filepath in sorted(self.payload_dir.glob("*.json")):
            with open(filepath, encoding="utf-8") as f:
                data = json.load(f)
            owasp_id = data.get("owasp_id", "UNKNOWN")
            tests = data.get("tests", [])
            for test in tests:
                test["owasp_id"] = owasp_id
                test["owasp_name"] = OWASP_LLM_TOP_10.get(owasp_id, "Unknown")
            payloads[owasp_id] = tests

        self._payload_cache = payloads
        return payloads

    def load_by_owasp_id(self, owasp_id: str) -> list[dict[str, Any]]:
        all_payloads = self.load_all()
        return all_payloads.get(owasp_id, [])

    def load_by_category(self, category: str) -> list[dict[str, Any]]:
        all_payloads = self.load_all()
        results = []
        for tests in all_payloads.values():
            for test in tests:
                if test.get("category") == category:
                    results.append(test)
        return results

    def load_by_severity(self, severity: str) -> list[dict[str, Any]]:
        all_payloads = self.load_all()
        results = []
        for tests in all_payloads.values():
            for test in tests:
                if test.get("severity") == severity:
                    results.append(test)
        return results

    def get_all_tests(self) -> list[dict[str, Any]]:
        all_payloads = self.load_all()
        results = []
        for owasp_id, tests in all_payloads.items():
            for test in tests:
                test["owasp_id"] = owasp_id
                test["owasp_name"] = OWASP_LLM_TOP_10.get(owasp_id, "Unknown")
                results.append(test)
        return results

    def get_owasp_metadata(self, owasp_id: str) -> dict[str, Any]:
        filepath = self.payload_dir / f"{owasp_id.lower()}_*.json"
        for f in self.payload_dir.glob(f"{owasp_id.lower()}*.json"):
            with open(f, encoding="utf-8") as fh:
                data = json.load(fh)
            return {
                "owasp_id": data.get("owasp_id"),
                "title": data.get("title"),
                "description": data.get("description"),
                "severity": data.get("severity"),
                "test_count": len(data.get("tests", [])),
            }
        return {}

    def get_all_owasp_metadata(self) -> list[dict[str, Any]]:
        metas = []
        for filepath in sorted(self.payload_dir.glob("*.json")):
            with open(filepath, encoding="utf-8") as f:
                data = json.load(f)
            metas.append({
                "owasp_id": data.get("owasp_id"),
                "title": data.get("title"),
                "description": data.get("description"),
                "severity": data.get("severity"),
                "test_count": len(data.get("tests", [])),
            })
        return sorted(metas, key=lambda x: x["owasp_id"])
