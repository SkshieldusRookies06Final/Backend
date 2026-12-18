package detect.model

import java.time.Instant

/**
 * DB에서 갓 읽은 날것 한 행(검증 전).
 *
 * 탐지 규칙 테이블의 칸 가운데 대조에 쓰는 일곱 칸과 `updated_at`만 담는다.
 * `name` · `description`은 표시용이라 읽지 않는다 — G-06 명세 「탐지 규칙 테이블」.
 */
final case class RawRuleRow(
    id: String,                          // 규칙 번호(형식 검사 전) — `R-` + 숫자 세 자리가 아니어도 일단 담는다
    engine: String,                      // 대조 방식 이름(허용 값 검사 전)
    sourceTypes: Vector[String],         // 볼 로그 소스 목록 — 비어 있으면 그 행은 형식 오류다
    conditionText: String,               // 조건 JSON 문자열 원문 — 파싱 전이며, 서명에는 이 원문이 그대로 들어간다
    onMissing: Option[String],           // 필드 없음 처리 — 빈 칸이면 None(기본값 `skip`을 나중에 채운다)
    priority: String,                    // 위험 등급(허용 값 검사 전)
    groupBy: String,                     // 그룹 키 필드 이름 — 비어 있으면 형식 오류
    updatedAt: Option[Instant]           // 마지막 수정 시각 — NULL이면 None. 서명에는 넣지 않는다(로그에서 반영 확인용)
) extends Serializable
