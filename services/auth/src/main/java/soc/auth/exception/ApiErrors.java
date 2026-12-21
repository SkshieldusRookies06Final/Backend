package soc.auth.exception;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.dao.DataAccessResourceFailureException;
import org.springframework.http.HttpStatus;
import org.springframework.http.HttpStatusCode;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.http.converter.HttpMessageNotReadableException;
import org.springframework.transaction.TransactionException;
import org.springframework.web.ErrorResponse;
import org.springframework.web.bind.annotation.ExceptionHandler;
import org.springframework.web.bind.annotation.RestControllerAdvice;

/** 오류를 기본 설계서의 오류 응답 형식 { "code", "message" }로 바꾼다. */
@RestControllerAdvice
public class ApiErrors {

    private static final Logger log = LoggerFactory.getLogger(ApiErrors.class);

    record Body(String code, String message) {
    }

    @ExceptionHandler
    ResponseEntity<Body> rejected(ApiException e) {
        return body(e.getStatus(), e.getCode(), e.getMessage());
    }

    /** 본문이 없거나 JSON이 아니다. */
    @ExceptionHandler
    ResponseEntity<Body> unreadable(HttpMessageNotReadableException e) {
        return rejected(ApiException.invalidParam("요청 본문을 읽을 수 없습니다"));
    }

    /** PostgreSQL에 닿지 못했다. */
    @ExceptionHandler({DataAccessResourceFailureException.class, TransactionException.class})
    ResponseEntity<Body> storeUnavailable(Exception e) {
        log.error("PostgreSQL에 닿지 못했다: {}", e.getMessage());
        return body(HttpStatus.SERVICE_UNAVAILABLE, "STORE_UNAVAILABLE", "저장소에 닿지 못했습니다");
    }

    /**
     * 위에 없는 나머지. Spring이 거절한 요청(없는 경로 · 받지 않는 메서드나 형식)과 예상 못 한 오류다.
     * 여기서 받지 않으면 Spring의 기본 모양으로 나간다.
     */
    @ExceptionHandler
    ResponseEntity<Body> others(Exception e) {
        if (e instanceof ErrorResponse rejected && rejected.getStatusCode().is4xxClientError()) {
            return rejected.getStatusCode().isSameCodeAs(HttpStatus.NOT_FOUND)
                    ? body(HttpStatus.NOT_FOUND, "NOT_FOUND", "없는 경로입니다")
                    : body(HttpStatus.BAD_REQUEST, "INVALID_PARAM", "받지 않는 형식의 요청입니다");
        }
        log.error("예상하지 못한 오류", e);
        return body(HttpStatus.INTERNAL_SERVER_ERROR, "INTERNAL_ERROR", "서버에서 오류가 났습니다");
    }

    /** 요청의 Accept와 상관없이 늘 JSON으로 보낸다. */
    private static ResponseEntity<Body> body(HttpStatusCode status, String code, String message) {
        return ResponseEntity.status(status).contentType(MediaType.APPLICATION_JSON).body(new Body(code, message));
    }
}
