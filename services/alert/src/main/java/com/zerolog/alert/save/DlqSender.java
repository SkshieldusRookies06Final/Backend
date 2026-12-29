package com.zerolog.alert.save;

/**
 * 정규화 후 DLQ로 보낸다(02-2_Topics.md "처리 실패 메시지 — DLQ").
 * 값은 `{"stage": "alert_save", "reason": …, "original": "<받은 메시지 값 그대로>"}`, 키는 로그 소스 값이다.
 */
public interface DlqSender {

    /**
     * 보내고 브로커의 확인을 기다린다.
     *
     * @param key      메시지의 `source_type`. 읽지 못했으면 null(키를 비운다)
     * @param original 받은 메시지 값 그대로
     * @param reason   `ALERT_INVALID` · `ALERT_SAVE_FAILED`
     * @throws DlqSendException 보내지 못했다. 그 메시지의 오프셋을 커밋하지 않고 그 메시지부터 다시 읽는다
     */
    void send(String key, String original, String reason);

    class DlqSendException extends RuntimeException {
        public DlqSendException(String message, Throwable cause) {
            super(message, cause);
        }
    }
}
