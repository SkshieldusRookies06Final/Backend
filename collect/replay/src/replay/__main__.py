import logging
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

from collector_agent.config import load_config
from collector_agent.log_config import (
    setup_logging,
)
from collector_agent.sender import (
    create_producer,
    send_until_acked,
)
from replay.records import (
    check_records,
    read_records,
    sort_records,
)
from replay.replay_files import (
    find_replay_file,
    load_replay_files,
)
from replay.event_times import (
    replay_start_time,
    set_event_times,
)
from replay.saved_run import load_run, save_run

logger = logging.getLogger(__name__)

RAW_TOPIC = "logs.raw.trail"

# 회차 번호의 파일 정보와
# 일어난 순서로 정렬한 기록을 반환
def load_records(config, round_number):
    files = load_replay_files(config["files_table"])
    info, path = find_replay_file(files, config["data_dir"], round_number)

    records = read_records(path)
    check_records(records)    # 틀리면 오류 발생
    return info, sort_records(records)

# 회차 하나를 처음부터 끝까지 리플레이
def main(config_path, round_number):
    setup_logging()
    config = load_config(config_path)

    # 1. 읽기: 실패하면 아무것도 보내지 않음
    try:
        info, records = load_records(config, round_number)
    except (OSError, ValueError, TypeError) as e:
        logger.error(
            "기록을 읽을 수 없어 보내지 않음",
            extra={"fields": {
                "type": "replay_read_failed",
                "round": round_number,
                "error": str(e),
            }})
        sys.exit(1)    # 오류로 끝냄

    # 2. 시작 시각까지 기다림(R-102 파일만)
    now = datetime.now(timezone.utc)
    started_at = replay_start_time(info.get("rule"), now)
    wait = started_at - now
    time.sleep(wait.total_seconds())

    # 3. 새 시각을 넣어 저장
    records = set_event_times(records, started_at)
    saved_path = Path(config["saved_path"])
    save_run(saved_path, {"round": round_number}, records)

    # 4. 저장한 바이트를 그대로 보냄
    _, messages = load_run(saved_path)
    kafka = config["kafka"]
    producer = create_producer(
        kafka["bootstrap_servers"],
        kafka["batch_max_bytes"],
        kafka.get("ca_path"),    # 값이 없으면 평문
    )
    send_until_acked(producer, RAW_TOPIC, messages)

    # 5. 모두 확인받았으므로 저장한 파일을 지움
    saved_path.unlink()
    logger.info("리플레이 끝", extra={"fields": {
        "type": "replay_done",
        "round": round_number,
        "sent": len(messages),
    }})

# 실행: python -m replay <설정 파일> <회차 번호>
# 예: python -m replay config.local.toml 1
if __name__ == "__main__":
    main(sys.argv[1], int(sys.argv[2]))