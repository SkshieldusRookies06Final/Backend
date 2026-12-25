import tomllib  # TOML 파일 읽기 라이브러리
from urllib.parse import urlparse

LOCALSTACK_HOSTS = {"localhost", "127.0.0.1", "localstack"}

# 설정 파일을 읽어 딕셔너리로 돌려주는 함수
def load_config(path):
    with open(path, "rb") as f:
        return tomllib.load(f)

# 로컬 설정인데 AWS 주소가 LocalStack이 아니면 시작하지 않게 막는 함수
def check_local_endpoint(config):
    env = config["env"]
    if env not in ("local", "cloud"):   # 오타 방지
        raise ValueError(f"env는 local 또는 cloud여야함: {env}")

    if env == "cloud":
        return  # cloud는 실제 AWS를 사용하므로 바로 return

    endpoint = config["aws"].get("endpoint_url")
    if endpoint:
        host = urlparse(endpoint).hostname  # url에서 host 이름만 parse
    else:
        host = None

    if host not in LOCALSTACK_HOSTS:
        raise ValueError(f"로컬 설정인데 AWS 주소가 LocalStack이 아님: {endpoint}")
    