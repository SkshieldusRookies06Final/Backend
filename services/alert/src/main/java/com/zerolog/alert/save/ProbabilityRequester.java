package com.zerolog.alert.save;

/**
 * 메시지 하나를 다루는 순서의 5번 — 새 알림의 정탐 확률을 ML 서비스에 요청한다(G07a-T-004 · ADR-177 · ADR-178).
 * 응답을 기다리지 않고 바로 돌아온다. 실패해도 알림 저장과 오프셋 커밋에는 영향이 없다.
 */
@FunctionalInterface
public interface ProbabilityRequester {

    /**
     * @param alertId 저장 문장이 돌려준 새 알림 번호
     * @param message `alerts.new`에서 받은 메시지 값 그대로(요청 본문 — 고치지 않는다)
     */
    void request(long alertId, String message);

    /** 요청하지 않는다(정탐 확률 요청을 보지 않는 단위 시험용). */
    ProbabilityRequester NONE = (alertId, message) -> {
    };
}
