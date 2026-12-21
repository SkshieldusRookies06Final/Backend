package com.zerolog.alert.web;

import com.zerolog.alert.alert.InvalidParamException;
import org.springframework.dao.DataAccessResourceFailureException;
import org.springframework.dao.RecoverableDataAccessException;
import org.springframework.dao.TransientDataAccessException;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.ExceptionHandler;
import org.springframework.web.bind.annotation.RestControllerAdvice;

/**
 * 오류를 `{ "code": "...", "message": "..." }`로 돌려준다(G07d-T-001). 오류 코드는 기본 설계서 "오류 코드" 표의 것만 쓴다.
 * 401 UNAUTHORIZED는 컨트롤러 앞의 UserIdFilter가 준다.
 */
@RestControllerAdvice
public class ApiErrors {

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
}
