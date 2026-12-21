package soc.auth.service;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.nio.charset.StandardCharsets;

import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.crypto.MACVerifier;
import com.nimbusds.jwt.SignedJWT;

import org.junit.jupiter.api.Test;

class TokenIssuerTest {

    static final String SECRET = "0123456789abcdef".repeat(4); // 64바이트. 알고리즘을 안 적으면 HS512가 되는 길이

    @Test
    void signsWithHs256AndCarriesOnlyThreeClaims() throws Exception {
        SignedJWT jwt = SignedJWT.parse(new TokenIssuer(SECRET, 60).issue("analyst1"));

        assertThat(jwt.getHeader().getAlgorithm()).isEqualTo(JWSAlgorithm.HS256);
        assertThat(jwt.verify(new MACVerifier(SECRET.getBytes(StandardCharsets.UTF_8)))).isTrue();
        var claims = jwt.getJWTClaimsSet();
        assertThat(claims.getClaims()).containsOnlyKeys("sub", "iat", "exp");
        assertThat(claims.getSubject()).isEqualTo("analyst1");
        assertThat(claims.getExpirationTime().getTime() - claims.getIssueTime().getTime()).isEqualTo(3_600_000);
    }

    @Test
    void failsStartupWhenSecretIsShorterThan32Bytes() {
        assertThatThrownBy(() -> new TokenIssuer("a".repeat(31), 60))
                .isInstanceOf(IllegalStateException.class).hasMessageContaining("JWT_SECRET");
    }
}
