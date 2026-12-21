package soc.auth.exception;

import org.springframework.http.HttpStatus;

/** 요청을 거절할 때 던진다. ApiErrors가 { "code", "message" }로 바꾼다. */
public class ApiException extends RuntimeException {

    private final HttpStatus status;
    private final String code;

    private ApiException(HttpStatus status, String code, String message) {
        super(message);
        this.status = status;
        this.code = code;
    }

    public HttpStatus getStatus() {
        return status;
    }

    public String getCode() {
        return code;
    }

    public static ApiException invalidParam(String message) {
        return new ApiException(HttpStatus.BAD_REQUEST, "INVALID_PARAM", message);
    }

    /** 아이디가 없는 때와 비밀번호가 틀린 때가 같은 응답이어야 한다(RQ-23). 그래서 이유를 받지 않는다. */
    public static ApiException authFailed() {
        return new ApiException(HttpStatus.UNAUTHORIZED, "AUTH_FAILED", "아이디 또는 비밀번호가 맞지 않습니다");
    }

    public static ApiException unauthorized() {
        return new ApiException(HttpStatus.UNAUTHORIZED, "UNAUTHORIZED", "로그인이 필요합니다");
    }

    public static ApiException tooManyAttempts() {
        return new ApiException(HttpStatus.TOO_MANY_REQUESTS, "TOO_MANY_ATTEMPTS", "시도가 너무 많습니다. 잠시 뒤 다시 시도하세요");
    }

    public static ApiException wrongEmployeeKey() {
        return new ApiException(HttpStatus.FORBIDDEN, "FORBIDDEN", "사원인증키가 맞지 않습니다");
    }
}
