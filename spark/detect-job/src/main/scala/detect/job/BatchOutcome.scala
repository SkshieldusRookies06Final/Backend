package detect.job

import detect.model.RuleSet


/** 마이크로배치 하나를 처리하고 남긴 "결과표". */
final case class BatchOutcome(
    batchId: Long,              // Spark가 매 마이크로배치마다 붙여 주는 일련번호 — 로그에서 "몇 번째 배치"인지 가리키는 표
    ruleSet: RuleSet,           // 이번 배치가 실제로 대조에 쓴 규칙셋(규칙 개수 · 서명 · 출처가 여기 들어 있다)
    rulesChanged: Boolean,      // 이번 배치부터 새 규칙셋으로 바뀌었는지(규칙이 추가 · 수정 · 삭제되어 서명이 달라졌다)
    redeployed: Boolean,        // 서명이 바뀌어 executor로 브로드캐스트를 새로 내보냈는지
    keptLastKnownGood: Boolean  // 규칙 DB에 닿지 못해 직전에 읽어 둔 규칙으로 계속 돌았는지(지금 불통 구간이라는 표시)
)
