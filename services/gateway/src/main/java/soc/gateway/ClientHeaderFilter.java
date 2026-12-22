package soc.gateway;

import java.net.InetSocketAddress;
import java.util.List;

import org.springframework.core.Ordered;
import org.springframework.core.annotation.Order;
import org.springframework.http.server.reactive.ServerHttpRequest;
import org.springframework.stereotype.Component;
import org.springframework.web.server.ServerWebExchange;
import org.springframework.web.server.WebFilter;
import org.springframework.web.server.WebFilterChain;

import reactor.core.publisher.Mono;

/**
 * 모든 요청에서 밖에서 들어온 X-User-Id · X-Client-Ip를 지우고 X-Client-Ip를 새로 붙인다.
 *
 * <p>뒤의 서비스는 두 헤더를 그대로 믿는다. 지우지 않으면 누구나 남인 척하거나(TH-17)
 * 주소를 꾸며 가입 시도 제한을 피할 수 있다(TH-1).
 */
@Component
@Order(Ordered.HIGHEST_PRECEDENCE)
public class ClientHeaderFilter implements WebFilter {

    static final String USER_ID = "X-User-Id";
    static final String CLIENT_IP = "X-Client-Ip";
    private static final String FORWARDED_FOR = "X-Forwarded-For";

    @Override
    public Mono<Void> filter(ServerWebExchange exchange, WebFilterChain chain) {
        String clientIp = clientIp(exchange.getRequest());
        ServerHttpRequest request = exchange.getRequest().mutate()
                .headers(headers -> {
                    headers.remove(USER_ID);
                    headers.set(CLIENT_IP, clientIp);
                })
                .build();
        return chain.filter(exchange.mutate().request(request).build());
    }

    /**
     * X-Forwarded-For의 마지막 값. 클라우드에서는 우리 ALB가 본 주소라 꾸밀 수 없다(첫 값은 요청한 쪽이 적을 수 있다).
     * 헤더가 없으면 게이트웨이에 연결한 쪽의 주소다.
     */
    static String clientIp(ServerHttpRequest request) {
        List<String> lines = request.getHeaders().getOrEmpty(FORWARDED_FOR);
        if (!lines.isEmpty()) {
            String line = lines.getLast();
            String last = line.substring(line.lastIndexOf(',') + 1).trim();
            if (!last.isEmpty()) {
                return last;
            }
        }
        InetSocketAddress remote = request.getRemoteAddress();
        return remote == null ? "unknown" : remote.getAddress().getHostAddress();
    }
}
