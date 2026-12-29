package soc.auth.service;

import java.time.Instant;
import java.util.regex.Pattern;

import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import soc.auth.exception.ApiException;
import soc.auth.repository.AuditLogRepository;
import soc.auth.repository.AuditLogRepository.Event;
import soc.auth.repository.SignupAttemptRepository;
import soc.auth.repository.UserRepository;

/** 가입. 처음 걸린 곳에서 멈춘다. 순서는 G-02 명세 "가입 (POST /auth/signup)"의 표다. */
@Service
public class SignupService {

    // auth_username_min 4 ~ auth_username_max 20. 영문 소문자로 시작한다
    private static final Pattern USERNAME = Pattern.compile("[a-z][a-z0-9_]{3,19}");
    // auth_password_min 8 ~ auth_password_max 64. ASCII 출력 문자만 받아 64자가 곧 64바이트다(BCrypt는 72바이트까지)
    private static final Pattern PASSWORD = Pattern.compile("[ -~]{8,64}");

    private final SignupAttemptRepository attempts;
    private final EmployeeKey employeeKey;
    private final UserRepository users;
    private final AuditLogRepository audit;
    private final PasswordEncoder passwordEncoder;

    public SignupService(SignupAttemptRepository attempts, EmployeeKey employeeKey, UserRepository users, AuditLogRepository audit,
            PasswordEncoder passwordEncoder) {
        this.attempts = attempts;
        this.employeeKey = employeeKey;
        this.users = users;
        this.audit = audit;
        this.passwordEncoder = passwordEncoder;
    }

    /** 거절(ApiException)해도 틀린 횟수와 감사 기록은 남아야 하므로 되돌리지 않는다. */
    @Transactional(noRollbackFor = ApiException.class)
    public Instant signup(String clientIp, String username, String password, String key) {
        // 막힌 동안에는 맞는 키도 받지 않는다. 키를 먼저 보면 막힌 채로 계속 맞혀 볼 수 있다.
        if (attempts.isBlocked(clientIp)) {
            audit.record(Event.SIGNUP_BLOCKED, username, clientIp);
            throw ApiException.tooManyAttempts();
        }
        if (key == null || key.isEmpty()) {
            throw ApiException.invalidParam("사원인증키를 넣으세요");
        }
        if (!employeeKey.matches(key)) {
            attempts.recordFailure(clientIp);
            audit.record(Event.SIGNUP_BAD_KEY, username, clientIp);
            throw ApiException.wrongEmployeeKey();
        }
        // 여기부터는 키가 맞는 사람만 온다. 그래서 "이미 있는 아이디"를 알려 줘도 된다.
        if (username == null || !USERNAME.matcher(username).matches()) {
            throw ApiException.invalidParam("아이디는 영문 소문자로 시작하는 4~20자이고, 영문 소문자, 숫자, 밑줄(_)만 쓸 수 있습니다");
        }
        if (password == null || !PASSWORD.matcher(password).matches()) {
            throw ApiException.invalidParam("비밀번호는 8~64자이고, 영문, 숫자, 기호만 쓸 수 있습니다");
        }
        Instant createdAt = users.insert(username, passwordEncoder.encode(password))
                .orElseThrow(() -> ApiException.invalidParam("이미 있는 아이디입니다"));
        attempts.reset(clientIp);
        audit.record(Event.SIGNUP_OK, username, clientIp);
        return createdAt;
    }
}
