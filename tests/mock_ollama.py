"""Máy chủ Ollama giả lập (chỉ để kiểm thử luồng Agent khi chưa có GPU/Ollama).

Chạy:  python -m tests.mock_ollama  (lắng nghe 127.0.0.1:11555)
Trả về báo cáo JSON hợp lệ, cố ý chèn 1 mã MITRE bịa (T9999) để kiểm thử bộ phát hiện ảo giác.
"""
import json
from http.server import BaseHTTPRequestHandler, HTTPServer

PORT = 11555


class H(BaseHTTPRequestHandler):
    def log_message(self, *a):  # noqa: D401
        pass

    def _send(self, obj):
        b = json.dumps(obj).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(b)))
        self.end_headers()
        self.wfile.write(b)

    def do_GET(self):
        if self.path == "/api/ps":
            self._send({"models": [{"name": "mock", "model": "mock", "size": 5 * 2**30, "size_vram": 4 * 2**30}]})
        else:
            self._send({"models": [{"name": "mock"}]})

    def do_POST(self):
        req = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        last = req["messages"][-1]["content"]
        if req.get("tools"):
            self._send({"message": {"role": "assistant", "content": "DONE"}, "eval_count": 3, "eval_duration": 10**8})
            return
        packed = "GUARDRAIL" in last
        rep = {
            "verdict": "Suspicious" if not packed else "Malicious",
            "confidence": 0.5, "malware_family": None,
            "capabilities": ["test"],
            "mitre_techniques": [
                {"technique_id": "T1057", "technique_name": "Process Discovery",
                 "evidence": ["CreateToolhelp32Snapshot"], "source": "IAT"},
                {"technique_id": "T9999", "technique_name": "Fake", "evidence": ["NotInFile"], "source": "IAT"}],
            "iocs": {"urls": [], "ips": [], "domains": [], "registry_keys": [], "file_paths": [], "other": []},
            "static_analysis_blind_spot": packed,
            "reasoning": "mock", "recommended_next_steps": ["mock"]}
        self._send({"message": {"role": "assistant", "content": json.dumps(rep)},
                    "total_duration": 2 * 10**9, "load_duration": 10**8, "prompt_eval_count": 1500,
                    "prompt_eval_duration": 5 * 10**8, "eval_count": 300, "eval_duration": 10**9})


if __name__ == "__main__":
    HTTPServer(("127.0.0.1", PORT), H).serve_forever()
