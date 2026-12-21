package soc.auth.service;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.catchThrowableOfType;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;

import java.time.Instant;
import java.util.Optional;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;
import org.springframework.security.crypto.password.PasswordEncoder;

import soc.auth.exception.ApiException;
import soc.auth.repository.AuditLogRepository;
import soc.auth.repository.AuditLogRepository.Event;
import soc.auth.repository.UserRepository;

class SignupServiceTest {

    static final String IP = "10.0.0.1";
    static final Instant CREATED = Instant.parse("2026-12-14T01:00:00Z");

    final EmployeeKey employeeKey = mock();
    final UserRepository users = mock();
    final AuditLogRepository audit = mock();
    final PasswordEncoder encoder = new BCryptPasswordEncoder(4);
    SignupService service;

    @BeforeEach
    void setUp() {
        when(employeeKey.matches("good-key")).thenReturn(true);
        when(users.insert(anyString(), anyString())).thenReturn(Optional.of(CREATED));
        service = new SignupService(employeeKey, users, audit, encoder);
    }

    ApiException reject(String username, String password, String key) {
        return catchThrowableOfType(ApiException.class, () -> service.signup(IP, username, password, key));
    }

    @Test
    void createsAccountWithHashedPasswordWhenKeyMatches() {
        assertThat(service.signup(IP, "analyst1", "Passw0rd!", "good-key")).isEqualTo(CREATED);
        verify(users).insert(eq("analyst1"), org.mockito.ArgumentMatchers.argThat(h -> encoder.matches("Passw0rd!", h)));
        verify(audit).record(Event.SIGNUP_OK, "analyst1", IP);
    }

    @Test
    void returns403AndCreatesNoAccountWhenKeyIsWrong() {
        assertThat(reject("analyst1", "Passw0rd!", "bad").getCode()).isEqualTo("FORBIDDEN");
        verify(users, never()).insert(any(), any());
        verify(audit).record(Event.SIGNUP_BAD_KEY, "analyst1", IP);
    }

    void assertInvalid(String username, String password, String key) {
        assertThat(reject(username, password, key).getCode()).isEqualTo("INVALID_PARAM");
        verify(users, never()).insert(any(), any());
        verifyNoInteractions(audit); // 400은 남기지 않는다
    }

    @Test
    void returns400WhenKeyIsMissing() {
        assertInvalid("analyst1", "Passw0rd!", null);
        assertInvalid("analyst1", "Passw0rd!", "");
    }

    @ParameterizedTest
    @ValueSource(strings = {"", "abc", "a23456789012345678901", "1abc", "_abc", "Analyst", "ana-lyst", "analyst ", "한글아이디", "abcd\n"})
    void returns400WhenUsernameFormatIsInvalid(String username) {
        assertInvalid(username, "Passw0rd!", "good-key");
    }

    @ParameterizedTest
    @ValueSource(strings = {"", "1234567", "비밀번호여덟자리", "Passw0rd\n"})
    void returns400WhenPasswordRuleIsNotMet(String password) {
        assertInvalid("analyst1", password, "good-key");
    }

    @Test
    void acceptsPasswordUpTo64Chars() {
        service.signup(IP, "analyst1", "x".repeat(64), "good-key");
        assertThat(reject("analyst1", "x".repeat(65), "good-key").getCode()).isEqualTo("INVALID_PARAM");
    }

    @Test
    void returns400WhenUsernameAndPasswordAreMissing() {
        assertInvalid(null, "Passw0rd!", "good-key");
        assertInvalid("analyst1", null, "good-key");
    }

    @Test
    void returns400WhenUsernameAlreadyExists() {
        when(users.insert(anyString(), anyString())).thenReturn(Optional.empty());
        assertThat(reject("analyst1", "Passw0rd!", "good-key").getCode()).isEqualTo("INVALID_PARAM");
        verifyNoInteractions(audit);
    }

    @Test
    void checksKeyFirstSoWrongKeyDoesNotRevealExistingUsername() {
        when(users.insert(anyString(), anyString())).thenReturn(Optional.empty());
        assertThat(reject("analyst1", "Passw0rd!", "bad").getCode()).isEqualTo("FORBIDDEN");
        assertThat(reject("X", "short", "bad").getCode()).isEqualTo("FORBIDDEN");
    }
}
