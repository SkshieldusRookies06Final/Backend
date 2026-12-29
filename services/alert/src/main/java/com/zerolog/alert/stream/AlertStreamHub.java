package com.zerolog.alert.stream;

import com.zerolog.alert.alert.AlertView;
import java.io.IOException;
import java.util.Set;
import java.util.concurrent.CopyOnWriteArraySet;
import org.springframework.context.event.ContextClosedEvent;
import org.springframework.context.event.EventListener;
import org.springframework.http.MediaType;
import org.springframework.stereotype.Component;
import org.springframework.web.servlet.mvc.method.annotation.SseEmitter;

/** 이 파드에 열린 스트림 연결들. 새 알림과 ping을 모든 연결에 보낸다(G07e-T-001). */
@Component
public class AlertStreamHub {

    static final String EVENT = "alert.created";

    // 요청 스레드(추가)와 주기 작업 스레드(보내기)가 같이 쓴다
    private final Set<SseEmitter> emitters = new CopyOnWriteArraySet<>();

    /** 새 연결. 시간 제한 없음(0) — 화면이 닫거나 보내기가 실패할 때까지 연다. */
    public SseEmitter connect() {
        SseEmitter emitter = new SseEmitter(0L);
        emitters.add(emitter);
        emitter.onCompletion(() -> emitters.remove(emitter));
        emitter.onTimeout(() -> emitters.remove(emitter));
        emitter.onError(e -> emitters.remove(emitter));
        send(emitter, SseEmitter.event().comment(" ping")); // 첫 줄을 보내야 응답 헤더가 나가 화면이 연결된 것을 안다
        return emitter;
    }

    /** 새 알림을 보낸다 — event:alert.created · id:번호 · data:목록과 같은 JSON 한 줄. */
    public void broadcast(AlertView alert) {
        for (SseEmitter emitter : emitters) {
            send(emitter, SseEmitter.event().name(EVENT).id(String.valueOf(alert.id()))
                    .data(alert, MediaType.APPLICATION_JSON));
        }
    }

    /** `: ping` 주석 줄. ALB가 유휴 연결을 끊지 않게 한다. */
    public void ping() {
        for (SseEmitter emitter : emitters) {
            send(emitter, SseEmitter.event().comment(" ping"));
        }
    }

    public int size() {
        return emitters.size();
    }

    /** 닫힌 연결이면 그 연결만 뺀다. */
    private void send(SseEmitter emitter, SseEmitter.SseEventBuilder event) {
        try {
            emitter.send(event);
        } catch (IOException | IllegalStateException e) {
            emitters.remove(emitter);
            emitter.completeWithError(e);
        }
    }

    /**
     * 서비스가 내려갈 때 모두 닫는다. 화면은 다시 연결한다.
     * 웹 서버의 정상 종료(열린 요청을 기다림)보다 먼저 돌아야 해서 종료 이벤트에서 닫는다.
     */
    @EventListener(ContextClosedEvent.class)
    void closeAll() {
        emitters.forEach(SseEmitter::complete);
        emitters.clear();
    }
}
