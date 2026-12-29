package soc.auth.service;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import org.junit.jupiter.api.Test;

class EmployeeKeyTest {

    @Test
    void hashIsLowercaseHexSha256() {
        // 값은 openssl로 따로 구했다: printf abc | openssl dgst -sha256
        assertThat(EmployeeKey.sha256("abc"))
                .isEqualTo("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
    }

    @Test
    void failsStartupWhenKeyIsBlank() {
        assertThatThrownBy(() -> new EmployeeKey(null, " "))
                .isInstanceOf(IllegalStateException.class).hasMessageContaining("EMPLOYEE_KEY");
    }
}
