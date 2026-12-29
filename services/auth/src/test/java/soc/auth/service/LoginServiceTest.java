package soc.auth.service;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.catchThrowableOfType;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.spy;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;

import java.util.Optional;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;
import org.springframework.security.crypto.password.PasswordEncoder;

import soc.auth.exception.ApiException;
import soc.auth.repository.AuditLogRepository;
import soc.auth.repository.AuditLogRepository.Event;
import soc.auth.repository.UserRepository;

class LoginServiceTest {

    static final String IP = "10.0.0.1";

    final UserRepository users = mock();
    final AuditLogRepository audit = mock();
    final PasswordEncoder encoder = spy(new BCryptPasswordEncoder(4));
    LoginService service;

    @BeforeEach
    void setUp() {
        when(users.findPasswordHash(any())).thenReturn(Optional.empty());
        when(users.findPasswordHash("analyst1")).thenReturn(Optional.of(new BCryptPasswordEncoder(4).encode("Passw0rd!")));
        service = new LoginService(users, audit, encoder);
    }

    ApiException reject(String username, String password) {
        return catchThrowableOfType(ApiException.class, () -> service.login(IP, username, password));
    }

    @Test
    void recordsLoginOkWhenCredentialsMatch() {
        service.login(IP, "analyst1", "Passw0rd!");
        verify(audit).record(Event.LOGIN_OK, "analyst1", IP);
    }

    @Test
    void wrongPasswordAndUnknownUsernameGiveSameError() {
        ApiException wrong = reject("analyst1", "wrong");
        ApiException unknown = reject("nobody", "wrong");
        assertThat(wrong.getCode()).isEqualTo("AUTH_FAILED");
        assertThat(unknown.getStatus()).isEqualTo(wrong.getStatus());
        assertThat(unknown.getCode()).isEqualTo(wrong.getCode());
        assertThat(unknown).hasMessage(wrong.getMessage());
        verify(audit).record(Event.LOGIN_FAIL, "nobody", IP);
    }

    @Test
    void unknownUsernameStillComparesHashOnce() {
        reject("nobody", "wrong");
        verify(encoder).matches(eq("wrong"), anyString());
    }

    @Test
    void veryLongPasswordIsJustWrong() {
        assertThat(reject("analyst1", "x".repeat(1000)).getCode()).isEqualTo("AUTH_FAILED");
    }

    @Test
    void returns400AndRecordsNothingWhenValueIsMissing() {
        assertThat(reject(null, "x").getCode()).isEqualTo("INVALID_PARAM");
        assertThat(reject("analyst1", "").getCode()).isEqualTo("INVALID_PARAM");
        verifyNoInteractions(audit);
    }
}
