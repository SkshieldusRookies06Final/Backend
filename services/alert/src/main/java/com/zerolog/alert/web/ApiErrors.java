package com.zerolog.alert.web;

import com.zerolog.alert.alert.InvalidParamException;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.dao.DataAccessResourceFailureException;
import org.springframework.dao.RecoverableDataAccessException;
import org.springframework.dao.TransientDataAccessException;
import org.springframework.http.HttpStatus;
import org.springframework.http.HttpStatusCode;
import org.springframework.http.ResponseEntity;
import org.springframework.web.ErrorResponse;
import org.springframework.web.bind.annotation.ExceptionHandler;
import org.springframework.web.bind.annotation.RestControllerAdvice;
import org.springframework.web.context.request.async.AsyncRequestNotUsableException;

/**
 * 오류를 `{ "code": "...", "message": "..." }`로 돌려준다(G07d-T-001). 오류 코드는 기본 설계서 "오류 코드" 표의 것만 쓴다.
 * 401 UNAUTHORIZED는 컨트롤러 앞의 UserIdFilter가 준다. 예상하지 못한 오류는 500 INTERNAL_ERROR(ADR-180).
 */
@RestControllerAdvice
public class ApiErrors {

    private static final Logger log = LoggerFactory.getLogger(ApiErrors.class);

    public record ErrorBody(String code, String message) {
    }

    @ExceptionHandler(InvalidParamException.class)
    ResponseEntity<ErrorBody> invalidParam(InvalidParamException e) {
        return ResponseEntity.status(HttpStatus.BAD_REQUEST).body(new ErrorBody("INVALID_PARAM", e.getMessage()));
    }

    /**
     * PostgreSQL에 닿지 못한다 — 연결을 얻지 못했거나(연결 대기 2초) 쓰던 연결이 끊겼다.
     * SQL이 틀린 것 같은 다른 DB 오류는 저장소 문제가 아니라 500으로 둔다.
     */
    @ExceptionHandler({DataAccessResourceFailureException.class, TransientDataAccessException.class,
            RecoverableDataAccessException.class})
    ResponseEntity<ErrorBody> storeUnavailable(Exception e) {
        return ResponseEntity.status(HttpStatus.SERVICE_UNAVAILABLE)
                .body(new ErrorBody("STORE_UNAVAILABLE", "저장소에 닿지 못했습니다"));
    }

    /**
     * 나머지 오류. Spring이 상태를 정해 둔 요청 오류(없는 경로 404 · 틀린 메서드 405 등)는 그 상태를 지키고,
     * 예상하지 못한 오류만 500 INTERNAL_ERROR다 — 원인은 응답에 싣지 않고 서버 로그에만 남긴다(ADR-180).
     */
    @ExceptionHandler(Exception.class)
    ResponseEntity<ErrorBody> unexpected(Exception e) {
        if (e instanceof AsyncRequestNotUsableException) {
            return null; // 화면이 이미 연결을 닫았다 — 돌려줄 곳이 없다
        }
        if (e instanceof ErrorResponse known) {
            HttpStatusCode status = known.getStatusCode();
            String code = status.value() == 404 ? "NOT_FOUND" : "INVALID_PARAM";
            return ResponseEntity.status(status).body(new ErrorBody(code, "요청을 처리할 수 없습니다"));
        }
        log.error("예상하지 못한 오류", e);
        return ResponseEntity.status(HttpStatus.INTERNAL_SERVER_ERROR)
                .body(new ErrorBody("INTERNAL_ERROR", "예상하지 못한 오류가 발생했습니다"));
    }
}
