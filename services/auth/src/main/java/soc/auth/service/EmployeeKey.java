package soc.auth.service;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.HexFormat;

import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.ApplicationArguments;
import org.springframework.boot.ApplicationRunner;
import org.springframework.stereotype.Component;

import soc.auth.repository.EmployeeKeyRepository;

/**
 * 사원인증키. 원문은 DB와 로그에 남기지 않고 SHA-256 해시로만 다룬다.
 *
 * <p>키는 32바이트 무작위 값이라 맞힐 수 없어 솔트가 필요 없다. 같은 키는 늘 같은 해시라서
 * 기동할 때마다 다시 넣어도 행은 하나다(PostgreSQL을 매일 복원한다).
 */
@Component
public class EmployeeKey implements ApplicationRunner {

    private final EmployeeKeyRepository repository;
    private final String hash;

    public EmployeeKey(EmployeeKeyRepository repository, @Value("${auth.employee-key}") String key) {
        if (key.isBlank()) {
            throw new IllegalStateException("EMPLOYEE_KEY가 비어 있다");
        }
        this.repository = repository;
        this.hash = sha256(key);
    }

    /** 기동할 때 키 행 하나를 맞춘다. DB에 닿지 못하면 예외가 나서 기동이 실패한다. */
    @Override
    public void run(ApplicationArguments args) {
        repository.save(hash);
    }

    /** 가입할 때 낸 값이 넣어 둔 키와 맞는가. */
    boolean matches(String input) {
        if (input == null) {
            return false;
        }
        String stored = repository.findHash();
        return MessageDigest.isEqual(stored.getBytes(StandardCharsets.UTF_8), sha256(input).getBytes(StandardCharsets.UTF_8));
    }

    /** 키 문자열의 UTF-8 바이트를 그대로 해시해 소문자 16진수 64자로 적는다. base64url을 풀지 않는다. */
    static String sha256(String key) {
        try {
            byte[] digest = MessageDigest.getInstance("SHA-256").digest(key.getBytes(StandardCharsets.UTF_8));
            return HexFormat.of().formatHex(digest);
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
        }
    }
}
