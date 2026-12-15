import tomllib  # TOML 파일 읽기 라이브러리

# 설정 파일을 읽어 딕셔너리로 돌려주는 함수
def load_config(path):
    with open(path, "rb") as f:
        return tomllib.load(f)