package soc.auth.service;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.catchThrowableOfType;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import java.time.Instant;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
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
        when(users.insert(anyString(), anyString())).thenReturn(CREATED);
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
}
