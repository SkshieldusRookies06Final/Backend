package soc.auth.service;

import java.util.Optional;
import java.util.UUID;

import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;

import soc.auth.exception.ApiException;
import soc.auth.repository.AuditLogRepository;
import soc.auth.repository.AuditLogRepository.Event;
import soc.auth.repository.UserRepository;

/** 로그인. 사원인증키는 묻지 않는다. 연속 실패 잠금은 G-22가 여기에 더한다. */
@Service
public class LoginService {

    private final UserRepository users;
    private final AuditLogRepository audit;
    private final PasswordEncoder passwordEncoder;
    private final String fakeHash;

    public LoginService(UserRepository users, AuditLogRepository audit, PasswordEncoder passwordEncoder) {
        this.users = users;
        this.audit = audit;
        this.passwordEncoder = passwordEncoder;
        this.fakeHash = passwordEncoder.encode(UUID.randomUUID().toString());
    }

    public void login(String clientIp, String username, String password) {
        if (username == null || username.isEmpty() || password == null || password.isEmpty()) {
            throw ApiException.invalidParam("아이디와 비밀번호를 모두 넣으세요");
        }
        // 없는 아이디도 가짜 해시와 한 번 비교한다. 건너뛰면 응답이 빨라져 아이디가 있는지 드러난다.
        Optional<String> stored = users.findPasswordHash(username);
        boolean passwordMatches = passwordEncoder.matches(password, stored.orElse(fakeHash));
        if (stored.isEmpty() || !passwordMatches) {
            audit.record(Event.LOGIN_FAIL, username, clientIp);
            throw ApiException.authFailed();
        }
        audit.record(Event.LOGIN_OK, username, clientIp);
    }
}
