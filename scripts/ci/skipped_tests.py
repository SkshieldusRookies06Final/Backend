"""건너뛴 시험을 GitHub 화면에 경고로 띄운다. 초록이어도 돌지 않은 시험이 있다는 것을 보이게 한다. 검사를 실패시키지는 않는다."""
import glob
import sys
import xml.etree.ElementTree as ET

total = skipped = 0
for path in sorted(glob.glob(sys.argv[1], recursive=True)):
    for case in ET.parse(path).getroot().iter("testcase"):
        total += 1
        if case.find("skipped") is not None:
            skipped += 1
            print(f"::warning title=건너뛴 시험::{case.get('classname')}.{case.get('name')}")
print(f"시험 {total}개 · 건너뜀 {skipped}개")
