"""지우기 안전장치의 회귀 시험(G08a-T-002). Elasticsearch 대신 이 프로세스 안의 가짜 HTTP 서버(127.0.0.1)만 쓴다.

- 리다이렉션: 허용한 주소가 307로 다른 곳을 가리켜도 DELETE가 그곳에 가지 않는다.
- 프록시: HTTP_PROXY 같은 환경 변수가 있어도 요청이 프록시로 가지 않는다.
각 시험은 같은 상황에서 보통의 requests는 그곳에 닿는다는 것(대조)도 같이 보여 시험이 헛돌지 않음을 확인한다.
"""
import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest
import requests

from .events import EventStore, UnsafeElasticsearch


class FakeServer:
    """받은 요청(메서드 · 경로)을 적어 두고 정해 둔 응답을 준다."""

    def __init__(self, status=200, location=None):
        self.requests = []
        outer = self

        class Handler(BaseHTTPRequestHandler):
            def _answer(self):
                outer.requests.append((self.command, self.path))
                body = json.dumps({"acknowledged": True}).encode()
                self.send_response(status)
                if location:
                    self.send_header("Location", location)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            do_GET = do_DELETE = do_POST = do_PUT = _answer

            def log_message(self, *args):
                pass

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.url = "http://127.0.0.1:%d" % self.server.server_port
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def close(self):
        self.server.shutdown()
        self.server.server_close()


@pytest.fixture
def servers():
    made = []

    def make(**kwargs):
        made.append(FakeServer(**kwargs))
        return made[-1]
    yield make
    for s in made:
        s.close()


@pytest.fixture
def no_proxy_env(monkeypatch):
    for name in ("HTTP_PROXY", "http_proxy", "HTTPS_PROXY", "https_proxy", "ALL_PROXY", "all_proxy",
                 "NO_PROXY", "no_proxy"):
        monkeypatch.delenv(name, raising=False)
    return monkeypatch


def test_reset_does_not_follow_307_to_another_target(servers, no_proxy_env):
    target = servers()                                       # 허용하지 않는 곳(공유 · 클라우드 대역)
    entry = servers(status=307, location=target.url + "/events-*")

    with pytest.raises(UnsafeElasticsearch, match="307"):
        EventStore(entry.url).reset()
    assert entry.requests == [("DELETE", "/events-*?allow_no_indices=true&ignore_unavailable=true")]
    assert target.requests == []

    # 대조: 보통의 requests는 307을 따라가 DELETE를 그대로 다른 곳에 보낸다.
    requests.delete(entry.url + "/events-*", timeout=5)
    assert target.requests == [("DELETE", "/events-*")]


def test_insert_does_not_follow_redirect(servers, no_proxy_env):
    target = servers()
    entry = servers(status=308, location=target.url + "/_bulk")
    from .events import make_event
    with pytest.raises(UnsafeElasticsearch, match="308"):
        EventStore(entry.url).insert(make_event())
    assert target.requests == []


def test_reset_ignores_proxy_environment(servers, no_proxy_env):
    es = servers()
    proxy = servers()                                        # 환경 변수가 가리키는 프록시
    for name in ("HTTP_PROXY", "http_proxy", "ALL_PROXY", "all_proxy"):
        no_proxy_env.setenv(name, proxy.url)

    EventStore(es.url).reset()
    assert [m for m, _ in es.requests] == ["DELETE"]
    assert proxy.requests == []

    # 대조: 환경을 믿는 보통의 세션은 같은 DELETE를 프록시로 보낸다.
    requests.Session().delete(es.url + "/events-*", timeout=5)
    assert [m for m, _ in proxy.requests] == ["DELETE"]
