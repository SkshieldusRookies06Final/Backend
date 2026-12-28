"""인수조건 시험이 같이 쓰는 도우미. 시험은 컴포즈 안쪽 네트워크에서 게이트웨이를 거쳐 부른다."""
import os
import uuid

import psycopg2
import pytest
import requests


class Gateway:
    """게이트웨이를 부른다. 시험마다 다른 주소(X-Forwarded-For)를 써서 가입 시도 제한이 서로 걸리지 않게 한다."""

    def __init__(self, client_ip):
        self.client_ip = client_ip

    def request(self, method, path, **kwargs):
        headers = {"X-Forwarded-For": self.client_ip, **kwargs.pop("headers", {})}
        url = os.environ["GATEWAY_URL"] + "/api" + path
        return requests.request(method, url, headers=headers, timeout=10, **kwargs)

    def get(self, path, **kwargs):
        return self.request("GET", path, **kwargs)

    def post(self, path, body):
        return self.request("POST", path, json=body)


@pytest.fixture
def client_ip():
    """실행마다 새 주소. 15분 안에 다시 돌려도 지난 실행의 막힘에 걸리지 않는다."""
    return "fd00::" + ":".join(uuid.uuid4().hex[i:i + 4] for i in range(0, 16, 4))


@pytest.fixture
def gateway(client_ip):
    return Gateway(client_ip)


@pytest.fixture
def query():
    """관리 계정으로 SQL을 돌려 행을 돌려준다. 시험 컨테이너에만 있는 길이다(G-02 결정 22)."""
    conn = psycopg2.connect(user=os.environ["POSTGRES_USER"], password=os.environ["POSTGRES_PASSWORD"],
                            dbname=os.environ.get("POSTGRES_DB", os.environ["POSTGRES_USER"]))
    conn.autocommit = True

    def run(sql, *params):
        with conn.cursor() as cur:
            cur.execute(sql, params)
            return cur.fetchall()

    yield run
    conn.close()


@pytest.fixture
def events():
    """검색 시험의 이벤트 넣기(G08a-T-002). 시험마다 앞서 `events-*`를 비운다.

    지우기는 로컬 컴포즈의 시험용 Elasticsearch에서만 한다. 클라우드 · 공유 주소면 지우지 않고 시험을 모두 멈춘다.
    """
    from .search.events import EventStore, UnsafeElasticsearch, is_test_address

    store = EventStore()
    if not is_test_address(store.url):
        pytest.exit("시험용 Elasticsearch가 아니라 지우지 않고 멈춘다: %s" % store.url,
                    returncode=pytest.ExitCode.USAGE_ERROR)
    if not store.reachable():
        pytest.fail("Elasticsearch에 닿지 못함: %s" % store.url)
    try:
        store.reset()
    except UnsafeElasticsearch as e:  # 위에서 막지만 reset도 스스로 막는다
        pytest.exit(str(e), returncode=pytest.ExitCode.USAGE_ERROR)
    return store
