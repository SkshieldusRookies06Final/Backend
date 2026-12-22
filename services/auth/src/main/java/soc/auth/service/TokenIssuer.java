package soc.auth.service;

import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.time.Instant;

import javax.crypto.spec.SecretKeySpec;

import com.nimbusds.jose.jwk.source.ImmutableSecret;

import org.springframework.beans.factory.annotation.Value;
import org.springframework.security.oauth2.jose.jws.MacAlgorithm;
import org.springframework.security.oauth2.jwt.JwsHeader;
import org.springframework.security.oauth2.jwt.JwtClaimsSet;
import org.springframework.security.oauth2.jwt.JwtEncoder;
import org.springframework.security.oauth2.jwt.JwtEncoderParameters;
import org.springframework.security.oauth2.jwt.NimbusJwtEncoder;
import org.springframework.stereotype.Component;

/** 로그인한 사람의 토큰(JWT · HS256)을 만든다. 싣는 값은 sub(아이디) · iat · exp 셋이다. */
@Component
public class TokenIssuer {

    private static final int MIN_SECRET_BYTES = 32; // HS256은 256비트보다 짧은 키를 받지 않는다

    private final JwtEncoder encoder;
    private final Duration lifetime;

    public TokenIssuer(@Value("${auth.jwt-secret}") String secret, @Value("${auth.token-minutes}") long minutes) {
        // 문자열의 UTF-8 바이트를 그대로 키로 쓴다. 16진수로 보여도 풀지 않는다(게이트웨이 · 시험 코드와 같게).
        byte[] key = secret.getBytes(StandardCharsets.UTF_8);
        if (key.length < MIN_SECRET_BYTES) {
            throw new IllegalStateException("JWT_SECRET은 32바이트 이상이어야 한다");
        }
        this.encoder = new NimbusJwtEncoder(new ImmutableSecret<>(new SecretKeySpec(key, "HmacSHA256")));
        this.lifetime = Duration.ofMinutes(minutes);
    }

    public String issue(String username) {
        Instant now = Instant.now();
        JwtClaimsSet claims = JwtClaimsSet.builder()
                .subject(username).issuedAt(now).expiresAt(now.plus(lifetime)).build();
        // 알고리즘을 적어 준다. 키 길이로 고르게 두면 64바이트 키에서 HS512가 되어 게이트웨이가 거절한다.
        JwsHeader header = JwsHeader.with(MacAlgorithm.HS256).build();
        return encoder.encode(JwtEncoderParameters.from(header, claims)).getTokenValue();
    }

    public Duration lifetime() {
        return lifetime;
    }
}
