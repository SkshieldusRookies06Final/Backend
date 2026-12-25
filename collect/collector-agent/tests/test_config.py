from pathlib import Path

import pytest 

from collector_agent.config import load_config, check_local_endpoint

# 저장소 내부의 견본 설정 파일 경로
SAMPLE_CONFIG = Path(__file__).parent.parent / "config.local.toml"

# 테스트용 설정 딕셔너리를 만드는 함수
def config_of(env, endpoint=None):
    aws = {"region" : "ap-northeast-2"}
    if endpoint:
        aws["endpoint_url"] = endpoint
    return {"env" : env, "aws" : aws}

# config 파일이 읽히고 안전장치를 통과하는지 확인
def test_sample_config_loads_and_passes_check():
    config = load_config(SAMPLE_CONFIG)
    check_local_endpoint(config)    # 예외가 나지 않으면 통과

    assert config["sources"][0]["log_group"] == "soc-cloudtrail"
    assert config["sources"][0]["topic"] == "logs.raw.trail"

# 안전장치가 통과시켜야 하는 경우
@pytest.mark.parametrize("env, endpoint", [
    ("local", "http://localhost:4566"),
    ("local", "http://127.0.0.1:4566"),
    ("local", "http://localstack:4566"),
    ("cloud", None),    # 클라우드는 주소 없이 실제 AWS
])  # 4쌍의 parameter가 각각 test가 진행됨
def test_check_local_endpoint_allows(env, endpoint):
    check_local_endpoint(config_of(env, endpoint)) # 예외가 나지 않으면 통과

# 안전장치가 막아야 하는 경우
@pytest.mark.parametrize("env, endpoint", [
    ("locl", "http://localhost:4566"),  # env 오타
    ("local", None),    # 로컬인데 주소가 없으면 실제 AWS로 감
    ("local", "https://logs.ap-northeast-2.amazonaws.com"), # 로컬인데 실제 AWS 주소
    ("local", "http://localhost.example.com:4566"), # 글자만 localhost로 시작하는 다른 주소
])  # 4쌍의 parameter가 각각 test가 진행됨
def test_check_local_endpoint_rejects(env, endpoint):
    with pytest.raises(ValueError): # 이 안에서 ValueError가 나야 통과
        check_local_endpoint(config_of(env, endpoint))