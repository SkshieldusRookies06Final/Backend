"""G-18 인수 테스트가 로컬/컨테이너 어디서든 gotestwaf 패키지를 import할 수 있도록 경로를 보강한다."""

from __future__ import annotations

from pathlib import Path
import sys

_GOTESTWAF_SRC = Path(__file__).resolve().parents[3] / "collect" / "gotestwaf" / "src"
if str(_GOTESTWAF_SRC) not in sys.path:
    sys.path.insert(0, str(_GOTESTWAF_SRC))
