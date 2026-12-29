"""지우기 · 넣기 안전장치의 회귀 시험(G08a-T-002). Elasticsearch 대신 이 프로세스 안의 가짜 HTTP 서버(127.0.0.1)만 쓴다.

- 포트 포워딩: 이 컴퓨터의 포트(kubectl port-forward로 공용 Elasticsearch일 수 있다)에는 아무 요청도 가지 않는다.
- 연결: 이름을 다시 풀지 않고, 확인한 IP의 9200번으로만 소켓을 연다.
- 리다이렉션: 허용한 주소가 307로 다른 곳을 가리켜도 DELETE가 그곳에 가지 않는다.
- 프록시: HTTP_PROXY 같은 환경 변수가 있어도 요청이 프록시로 가지 않는다.
각 시험은 같은 상황에서 보통의 requests는 그곳에 닿는다는 것(대조)도 같이 보여 시험이 헛돌지 않음을 확인한다.
"""
import ipaddress
import json
import socket
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest
import requests

from urllib3.util import connection

from .events import CLUSTER_ENV, EventStore, UnsafeElasticsearch, make_event

ES = ("172.18.0.2", 9200)
IDENTITY = {"cluster_name": "safety-test", "nodes": {"n1": {"http": {"publish_address": "%s:%d" % ES}}}}
ASK = ("GET", "/_nodes/_local/http")


class FakeServer:
    """받은 요청(메서드 · 경로)을 적어 두고 정해 둔 응답을 준다."""

    def __init__(self, status=200, location=None, identify=True):
        self.requests = []
        outer = self

        class Handler(BaseHTTPRequestHandler):
            def _answer(self):
                outer.requests.append((self.command, self.path))
                self.rfile.read(int(self.headers.get("Content-Length") or 0))  # 안 읽고 닫으면 윈도우에서 연결이 끊긴다
                asked = identify and (self.command, self.path) == ASK
                body = json.dumps(IDENTITY if asked else {"acknowledged": True}).encode()
                self.send_response(200 if asked else status)
                if location and not asked:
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
                 "NO_PROXY", "no_proxy", "KUBERNETES_SERVICE_HOST", "ELASTICSEARCH_URL"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv(CLUSTER_ENV, "safety-test")
    return monkeypatch


@pytest.fixture
def compose_store(no_proxy_env):
    """가짜 서버를 컴포즈의 Elasticsearch 자리(172.18.0.2:9200)에 둔다. 소켓을 여는 곳만 바꾸고 connected에 적는다."""
    real = connection.create_connection

    def make(server):
        def connect(address, *args, **kwargs):
            make.connected.append(address)
            return real(("127.0.0.1", server.server.server_port) if address == ES else address, *args, **kwargs)
        no_proxy_env.setattr(connection, "create_connection", connect)
        return EventStore(
            "http://elasticsearch:9200",
            resolve=lambda host, port, family=0, proto=0: [(family, socket.SOCK_STREAM, proto, "", (ES[0], port))],
            routes=lambda: [(ipaddress.ip_network("172.18.0.0/16"), ipaddress.ip_address("0.0.0.0"))])
    make.connected = []
    return make


WRITES = pytest.mark.parametrize("write", [lambda s: s.reset(), lambda s: s.insert(make_event())], ids=["reset", "insert"])


@WRITES
@pytest.mark.parametrize("host", ["127.0.0.1", "localhost"])
def test_port_forwarded_elasticsearch_gets_no_request(servers, no_proxy_env, host, write):
    shared = servers()                                       # kubectl port-forward 자리: 이 컴퓨터의 포트
    url = shared.url.replace("127.0.0.1", host)
    with pytest.raises(UnsafeElasticsearch):
        write(EventStore(url))
    assert shared.requests == []

    # 대조: 보통의 requests는 같은 주소로 그 서버에 닿는다.
    requests.delete(url + "/events-*", timeout=5)
    assert shared.requests == [("DELETE", "/events-*")]


def test_sockets_open_only_to_the_identified_ip(servers, compose_store, monkeypatch):
    """이름을 확인한 뒤 DNS가 공용 Elasticsearch로 바뀌어도 연결은 확인한 IP로 간다."""
    es, looked_up = servers(), []
    real = socket.getaddrinfo
    store = compose_store(es)
    monkeypatch.setattr(socket, "getaddrinfo", lambda host, *a, **k: looked_up.append(host) or real(host, *a, **k))
    store.reset()
    store.insert(make_event())
    assert [m for m, _ in es.requests] == ["GET", "DELETE", "POST"]
    assert compose_store.connected and set(compose_store.connected) == {ES}
    assert "elasticsearch" not in looked_up


@WRITES
def test_unidentified_server_gets_no_write(servers, compose_store, write):
    es = servers(identify=False)
    with pytest.raises(UnsafeElasticsearch):
        write(compose_store(es))
    assert es.requests == [ASK]


def test_question_is_not_redirected(servers, compose_store):
    target = servers()
    entry = servers(status=302, location=target.url + ASK[1], identify=False)
    with pytest.raises(UnsafeElasticsearch, match="302"):
        compose_store(entry).reset()
    assert entry.requests == [ASK] and target.requests == []


def test_reset_does_not_follow_307_to_another_target(servers, compose_store):
    target = servers()                                       # 허용하지 않는 곳(공유 · 클라우드 대역)
    entry = servers(status=307, location=target.url + "/events-*")

    with pytest.raises(UnsafeElasticsearch, match="307"):
        compose_store(entry).reset()
    assert entry.requests == [ASK, ("DELETE", "/events-*?allow_no_indices=true&ignore_unavailable=true")]
    assert target.requests == []

    # 대조: 보통의 requests는 307을 따라가 DELETE를 그대로 다른 곳에 보낸다.
    requests.delete(entry.url + "/events-*", timeout=5)
    assert target.requests == [("DELETE", "/events-*")]


def test_insert_does_not_follow_redirect(servers, compose_store):
    target = servers()
    entry = servers(status=308, location=target.url + "/_bulk")
    with pytest.raises(UnsafeElasticsearch, match="308"):
        compose_store(entry).insert(make_event())
    assert entry.requests == [ASK, ("POST", "/_bulk?refresh=true")]
    assert target.requests == []


@WRITES
def test_write_ignores_proxy_environment(servers, no_proxy_env, compose_store, write):
    es = servers()
    proxy = servers()                                        # 환경 변수가 가리키는 프록시
    for name in ("HTTP_PROXY", "http_proxy", "ALL_PROXY", "all_proxy"):
        no_proxy_env.setenv(name, proxy.url)

    write(compose_store(es))
    assert len(es.requests) == 2
    assert proxy.requests == []

    # 대조: 환경을 믿는 보통의 세션은 같은 DELETE를 프록시로 보낸다.
    requests.Session().delete(es.url + "/events-*", timeout=5)
    assert [m for m, _ in proxy.requests] == ["DELETE"]
