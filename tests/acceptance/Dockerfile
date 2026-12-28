# 인수조건 시험 컨테이너(컴포즈의 test 프로필). 시험 파일은 컴포즈가 /tests에 붙인다.
FROM python:3.12-slim
COPY requirements.txt /
RUN pip install --no-cache-dir -r /requirements.txt
ENV PYTHONDONTWRITEBYTECODE=1
WORKDIR /tests
CMD ["pytest"]
