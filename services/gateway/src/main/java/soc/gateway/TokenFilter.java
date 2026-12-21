package soc.gateway;

import java.nio.charset.StandardCharsets;
import java.time.Duration;

import javax.crypto.spec.SecretKeySpec;

import org.springframework.beans.factory.annotation.Value;
import org.springframework.core.Ordered;
import org.springframework.core.annotation.Order;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpMethod;
import org.springframework.http.HttpStatus;
import org.springframework.http.server.PathContainer;
import org.springframework.http.server.reactive.ServerHttpRequest;
import org.springframework.security.oauth2.jose.jws.MacAlgorithm;
import org.springframework.security.oauth2.jwt.JwtException;
import org.springframework.security.oauth2.jwt.JwtTimestampValidator;
import org.springframework.security.oauth2.jwt.NimbusReactiveJwtDecoder;
import org.springframework.security.oauth2.jwt.ReactiveJwtDecoder;
import org.springframework.stereotype.Component;
import org.springframework.web.server.ServerWebExchange;
import org.springframework.web.server.WebFilter;
import org.springframework.web.server.WebFilterChain;
import org.springframework.web.util.pattern.PathPattern;
import org.springframework.web.util.pattern.PathPatternParser;

import reactor.core.publisher.Mono;

/**
 * 가입 · 로그인 말고 /api 아래의 모든 요청은 토큰이 있어야 한다. 새 서비스의 경로도 저절로 막힌다.
 *
 * <p>토큰이 맞으면 그 주인(sub)을 X-User-Id로 붙여 보낸다. 아니면 서비스로 보내지 않고 401을 돌려준다.
 * 밖에서 들어온 X-User-Id는 앞의 ClientHeaderFilter가 이미 지웠다.
 */
@Component
@Order(Ordered.HIGHEST_PRECEDENCE + 10)
public class TokenFilter implements WebFilter {

    private static final int MIN_SECRET_BYTES = 32;
    private static final String BEARER = "Bearer ";

    // 라우팅과 같은 방법(PathPattern)으로 경로를 본다. 문자열로 비교하면 /%61pi/... 같은 경로가 빠져나간다.
    private static final PathPattern API = PathPatternParser.defaultInstance.parse("/api/**");
    private static final PathPattern SIGNUP = PathPatternParser.defaultInstance.parse("/api/auth/signup");
    private static final PathPattern LOGIN = PathPatternParser.defaultInstance.parse("/api/auth/login");

    private final ReactiveJwtDecoder decoder;

    public TokenFilter(@Value("${gateway.jwt-secret}") String secret) {
        byte[] key = secret.getBytes(StandardCharsets.UTF_8); // 인증 서비스와 같이 문자열의 바이트를 그대로 쓴다
        if (key.length < MIN_SECRET_BYTES) {
            throw new IllegalStateException("JWT_SECRET은 32바이트 이상이어야 한다");
        }
        NimbusReactiveJwtDecoder nimbus = NimbusReactiveJwtDecoder
                .withSecretKey(new SecretKeySpec(key, "HmacSHA256"))
                .macAlgorithm(MacAlgorithm.HS256) // 다른 alg의 토큰은 거절한다
                .build();
        nimbus.setJwtValidator(new JwtTimestampValidator(Duration.ZERO)); // 기본 허용 시간 60초를 두지 않는다
        this.decoder = nimbus;
    }

    @Override
    public Mono<Void> filter(ServerWebExchange exchange, WebFilterChain chain) {
        ServerHttpRequest request = exchange.getRequest();
        if (!needsToken(request)) {
            return chain.filter(exchange);
        }
        return tokenOwner(request)
                .defaultIfEmpty("")
                .flatMap(user -> {
                    if (user.isEmpty()) {
                        return ApiErrorHandler.write(exchange.getResponse(),
                                HttpStatus.UNAUTHORIZED, "UNAUTHORIZED", "로그인이 필요합니다");
                    }
                    ServerHttpRequest withUser = request.mutate()
                            .headers(headers -> headers.set(ClientHeaderFilter.USER_ID, user)).build();
                    return chain.filter(exchange.mutate().request(withUser).build());
                });
    }

    private static boolean needsToken(ServerHttpRequest request) {
        PathContainer path = request.getPath().pathWithinApplication();
        boolean open = request.getMethod() == HttpMethod.POST && (SIGNUP.matches(path) || LOGIN.matches(path));
        return isApi(request) && !open;
    }

    static boolean isApi(ServerHttpRequest request) {
        return API.matches(request.getPath().pathWithinApplication());
    }

    /** 토큰의 주인. 토큰이 없거나 서명이 틀렸거나 지났으면 비어 있다. */
    private Mono<String> tokenOwner(ServerHttpRequest request) {
        String header = request.getHeaders().getFirst(HttpHeaders.AUTHORIZATION);
        if (header == null || !header.regionMatches(true, 0, BEARER, 0, BEARER.length())) {
            return Mono.empty();
        }
        return decoder.decode(header.substring(BEARER.length()).trim())
                .filter(jwt -> jwt.getExpiresAt() != null && jwt.getSubject() != null) // 끝이 없는 토큰은 받지 않는다
                .map(jwt -> jwt.getSubject())
                .onErrorResume(JwtException.class, e -> Mono.empty());
    }
}
