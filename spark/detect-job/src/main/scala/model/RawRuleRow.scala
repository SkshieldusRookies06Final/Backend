package spark.detectmodel.detect.model

import java.time.Instant

/** DB에서 갓 읽은 날것 한 행(검증 전).
 */
final case class RawRuleRow(
    id: String,                          // 규칙 번호(형식 검사 전) — `R-` + 숫자 세 자리가 아니어도 일단 담는다
    name: String,                        // 규칙 이름 — NULL이면 null 그대로(규칙으로 바꿀 때 빈 문자열로 채운다)
    engine: String,                      // 대조 방식 이름(허용 값 검사 전)
    sourceTypes: Vector[String],         // 볼 로그 소스 목록 — 비어 있으면 그 행은 형식 오류다
    conditionText: String,               // 조건 JSON 문자열 원문 — 파싱 전이며, 서명에는 이 원문이 그대로 들어간다
    onMissing: Option[String],           // 필드 없음 처리 — 빈 칸이면 None(기본값 `skip`을 나중에 채운다)
    priority: String,                    // 위험 등급(허용 값 검사 전)
    groupBy: String,                     // 그룹 키 필드 이름 — 비어 있으면 형식 오류
    description: Option[String],         // 설명 — NULL 허용
    updatedAt: Option[Instant]           // 마지막 수정 시각 — NULL이면 None
) extends Serializable
