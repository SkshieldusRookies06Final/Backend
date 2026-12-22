package com.zerolog.alert.stream;

import org.springframework.http.MediaType;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.servlet.mvc.method.annotation.SseEmitter;

/** 새 알림 스트림(SSE, G07e-T-001). X-User-Id가 없으면 UserIdFilter가 401로 막는다. */
@RestController
public class AlertStreamController {

    private final AlertStreamHub hub;

    public AlertStreamController(AlertStreamHub hub) {
        this.hub = hub;
    }

    /** 연결만 열고 돌려준다. 보내는 일은 AlertStreamPoller가 한다. */
    @GetMapping(path = "/alerts/stream", produces = MediaType.TEXT_EVENT_STREAM_VALUE)
    public SseEmitter stream() {
        return hub.connect();
    }
}
