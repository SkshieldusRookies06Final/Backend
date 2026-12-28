package soc.auth.service;

import java.time.Instant;

import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import soc.auth.exception.ApiException;
import soc.auth.repository.AuditLogRepository;
import soc.auth.repository.AuditLogRepository.Event;
import soc.auth.repository.UserRepository;

/** 가입. 처음 걸린 곳에서 멈춘다. 순서는 G-02 명세 "가입 (POST /auth/signup)"의 표다. */
@Service
public class SignupService {

    private final EmployeeKey employeeKey;
    private final UserRepository users;
    private final AuditLogRepository audit;
    private final PasswordEncoder passwordEncoder;

    public SignupService(EmployeeKey employeeKey, UserRepository users, AuditLogRepository audit, PasswordEncoder passwordEncoder) {
        this.employeeKey = employeeKey;
        this.users = users;
        this.audit = audit;
        this.passwordEncoder = passwordEncoder;
    }

    /** 거절(ApiException)해도 감사 기록은 남아야 하므로 되돌리지 않는다. */
    @Transactional(noRollbackFor = ApiException.class)
    public Instant signup(String clientIp, String username, String password, String key) {
        if (!employeeKey.matches(key)) {
            audit.record(Event.SIGNUP_BAD_KEY, username, clientIp);
            throw ApiException.wrongEmployeeKey();
        }
        Instant createdAt = users.insert(username, passwordEncoder.encode(password));
        audit.record(Event.SIGNUP_OK, username, clientIp);
        return createdAt;
    }
}
