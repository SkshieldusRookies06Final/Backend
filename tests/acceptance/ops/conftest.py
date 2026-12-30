import os

import pytest
from confluent_kafka import Producer
from confluent_kafka.admin import AdminClient

from .ops_support import kafka_ssl_conf, pg_connect


@pytest.fixture
def ops_pg_admin():
    conn = pg_connect(os.environ["POSTGRES_USER"], os.environ["POSTGRES_PASSWORD"], autocommit=True)
    yield conn
    conn.close()


@pytest.fixture(scope="session")
def ops_kafka_admin():
    return AdminClient(kafka_ssl_conf())


@pytest.fixture(scope="session")
def ops_kafka_producer():
    return Producer(kafka_ssl_conf(**{"acks": "all", "message.timeout.ms": 5000}))
