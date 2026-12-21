package soc.gateway;

import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.Date;

import com.nimbusds.jose.JOSEException;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.crypto.MACSigner;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;

/** 시험용 토큰. */
final class Tokens {

    static final String SECRET = "test-secret-test-secret-test-secret-test-secret-test-secret-64by"; // HS512도 되는 길이

    static String valid(String user) {
        return sign(JWSAlgorithm.HS256, SECRET, user, Instant.now().plusSeconds(60));
    }

    static String sign(JWSAlgorithm alg, String secret, String user, Instant expiresAt) {
        JWTClaimsSet claims = new JWTClaimsSet.Builder().subject(user)
                .expirationTime(expiresAt == null ? null : Date.from(expiresAt)).build();
        SignedJWT jwt = new SignedJWT(new JWSHeader(alg), claims);
        try {
            jwt.sign(new MACSigner(secret.getBytes(StandardCharsets.UTF_8)));
        } catch (JOSEException e) {
            throw new IllegalStateException(e);
        }
        return jwt.serialize();
    }

    private Tokens() {
    }
}
