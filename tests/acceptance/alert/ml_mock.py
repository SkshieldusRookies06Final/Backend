"""흉내 ML 서버(G07a-T-004) — 진짜 ML 서비스(G-36) 대신 알림 처리 작업의 정탐 확률 요청을 받는다.

- POST /predict         받은 요청을 기록하고, 정해 둔 응답을 차례로 돌려준다(늦게 답하기 포함).
                        정해 둔 응답이 다 떨어지면 503 — ML 서비스가 없는 것과 같다(정탐 확률이 비어 있다).
                        그래서 응답을 정하지 않은 시험(G07a-T-002 등)의 알림은 ml_probability가 비어 있다.
- POST /_mock/script    정해 둘 응답 목록을 바꾼다. 본문 {"responses": [{"status": 200, "body": {...}, "delay": 0}, …]}
- GET  /_mock/requests  받은 /predict 요청 [{"method", "path", "content_type", "body"(받은 문자열 그대로), "at"}]
- POST /_mock/reset     기록과 정해 둔 응답을 비운다.

표준 라이브러리만 쓴다. 컴포즈 시험 프로필의 ml-mock 서비스가 이 파일을 띄운다:
  python /tests/alert/ml_mock.py   (포트는 ML_MOCK_PORT, 기본 8000 — ml_service_url의 포트와 같다)
"""
import json
import os
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

DEFAULT = {"status": 503, "body": {"error": "no scripted response"}, "delay": 0}

_lock = threading.Lock()
_script = []
_requests = []


class Handler(BaseHTTPRequestHandler):
    server_version = "ml-mock/1"

    def _read(self):
        n = int(self.headers.get("Content-Length") or 0)
        return self.rfile.read(n).decode("utf-8") if n else ""

    def _send(self, status, body):
        data = body if isinstance(body, str) else json.dumps(body)
        raw = data.encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        try:
            self.wfile.write(raw)
        except (BrokenPipeError, ConnectionResetError):
            pass  # 부르는 쪽이 기다리다 끊었다(시간 초과 시험)

    def do_GET(self):
        if self.path == "/_mock/requests":
            with _lock:
                self._send(200, list(_requests))
        elif self.path == "/health":
            self._send(200, {"status": "ok"})
        else:
            self._send(404, {"error": "not found"})

    def do_POST(self):
        body = self._read()
        if self.path == "/predict":
            with _lock:
                _requests.append({"method": "POST", "path": self.path,
                                  "content_type": self.headers.get("Content-Type"),
                                  "body": body, "at": time.time()})
                step = _script.pop(0) if _script else DEFAULT
            if step.get("delay"):
                time.sleep(float(step["delay"]))
            self._send(int(step.get("status", 200)), step.get("body", ""))
        elif self.path == "/_mock/script":
            responses = json.loads(body or "{}").get("responses", [])
            with _lock:
                _script[:] = responses
            self._send(200, {"queued": len(responses)})
        elif self.path == "/_mock/reset":
            with _lock:
                _script.clear()
                _requests.clear()
            self._send(200, {"reset": True})
        else:
            self._send(404, {"error": "not found"})

    def log_message(self, fmt, *args):  # 요청마다 한 줄 — 시험이 실패했을 때 컨테이너 로그로 본다
        print("[ml-mock] " + fmt % args, flush=True)


def serve(port):
    httpd = ThreadingHTTPServer(("0.0.0.0", port), Handler)
    httpd.daemon_threads = True
    httpd.serve_forever()


if __name__ == "__main__":
    serve(int(os.environ.get("ML_MOCK_PORT", "8000")))
