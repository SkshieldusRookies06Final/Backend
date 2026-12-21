package soc.gateway;

import java.io.IOException;
import java.nio.charset.StandardCharsets;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.core.annotation.Order;
import org.springframework.http.HttpStatus;
import org.springframework.http.HttpStatusCode;
import org.springframework.http.MediaType;
import org.springframework.http.server.reactive.ServerHttpResponse;
import org.springframework.stereotype.Component;
import org.springframework.web.ErrorResponse;
import org.springframework.web.server.ServerWebExchange;
import org.springframework.web.server.WebExceptionHandler;

import reactor.core.publisher.Mono;

/**
 * 게이트웨이에서 난 오류를 기본 설계서의 오류 응답 형식 { "code", "message" }로 바꾼다.
 * 서비스가 돌려준 오류는 여기로 오지 않고 그대로 지나간다. /api가 아닌 요청(화면)은 Spring에 맡긴다.
 */
@Component
@Order(-2) // Spring Boot의 기본 처리(-1)보다 먼저 받는다
public class ApiErrorHandler implements WebExceptionHandler {

    private static final Logger log = LoggerFactory.getLogger(ApiErrorHandler.class);

    @Override
    public Mono<Void> handle(ServerWebExchange exchange, Throwable e) {
        ServerHttpResponse response = exchange.getResponse();
        if (response.isCommitted() || !TokenFilter.isApi(exchange.getRequest())) {
            return Mono.error(e);
        }
        HttpStatusCode status = e instanceof ErrorResponse known ? known.getStatusCode() : null;
        if (status != null && status.is4xxClientError()) {
            return status.isSameCodeAs(HttpStatus.NOT_FOUND)
                    ? write(response, HttpStatus.NOT_FOUND, "NOT_FOUND", "없는 경로입니다")
                    : write(response, HttpStatus.BAD_REQUEST, "INVALID_PARAM", "받지 않는 형식의 요청입니다");
        }
        // 맡은 서비스가 꺼졌거나 연결이 끊겼다. 주소를 못 찾는 것과 연결 시간 초과도 IOException이다.
        if (e instanceof IOException || (status != null && !status.isSameCodeAs(HttpStatus.INTERNAL_SERVER_ERROR))) {
            log.error("서비스에 닿지 못했다: {} {}", exchange.getRequest().getPath(), e.toString());
            return write(response, HttpStatus.SERVICE_UNAVAILABLE, "SERVICE_UNAVAILABLE", "서비스에 닿지 못했습니다");
        }
        log.error("예상하지 못한 오류: {}", exchange.getRequest().getPath(), e);
        return write(response, HttpStatus.INTERNAL_SERVER_ERROR, "INTERNAL_ERROR", "서버에서 오류가 났습니다");
    }

    /** code와 message에는 코드에 적은 말만 넣는다. 요청에서 온 값을 넣지 않으므로 따로 이스케이프하지 않는다. */
    static Mono<Void> write(ServerHttpResponse response, HttpStatus status, String code, String message) {
        byte[] json = "{\"code\":\"%s\",\"message\":\"%s\"}".formatted(code, message).getBytes(StandardCharsets.UTF_8);
        response.setStatusCode(status);
        response.getHeaders().setContentType(MediaType.APPLICATION_JSON);
        return response.writeWith(Mono.just(response.bufferFactory().wrap(json)));
    }
}
