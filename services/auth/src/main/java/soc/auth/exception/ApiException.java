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

    public static ApiException wrongEmployeeKey() {
        return new ApiException(HttpStatus.FORBIDDEN, "FORBIDDEN", "사원인증키가 맞지 않습니다");
    }
}
