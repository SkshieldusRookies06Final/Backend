package spark.detectmodel.detect.job

import spark.detectmodel.detect.model.RuleSet

/** 마이크로배치 하나를 처리하고 남긴 "결과표".
 *
 * 배치가 끝날 때마다 "이번엔 어떤 규칙으로 돌았고, 규칙이 바뀌었는지, 새로 배포했는지"를
 * 로그 한 줄로 남기고 테스트에서도 확인해야 한다. 그 값들을 한데 묶어 돌려주는 그릇이 이 클래스다.
 * 값만 담는 불변 클래스라 스스로 계산하지 않는다 — 판단은 DetectJob이 하고, 여기에는 그 결과만 담긴다.
 */
final case class BatchOutcome(
    batchId: Long,              // Spark가 매 마이크로배치마다 붙여 주는 일련번호 — 로그에서 "몇 번째 배치"인지 가리키는 표
    ruleSet: RuleSet,           // 이번 배치가 실제로 대조에 쓴 규칙셋(규칙 개수 · 서명 · 출처가 여기 들어 있다)
    rulesChanged: Boolean,      // 이번에 다시 읽은 규칙의 서명이 직전과 달랐는지(규칙이 추가 · 수정 · 삭제되었다)
    redeployed: Boolean,        // 서명이 바뀌어 executor로 브로드캐스트를 새로 내보냈는지
    keptLastKnownGood: Boolean  // 규칙 DB에 닿지 못해 직전에 읽어 둔 규칙으로 계속 돌았는지(지금 불통 구간이라는 표시)
)
