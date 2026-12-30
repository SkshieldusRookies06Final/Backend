package soc.auth.repository;

import static org.assertj.core.api.Assertions.assertThat;

import org.junit.jupiter.api.Test;

class AuditLogRepositoryTest {

    @Test
    void keepsOnlyFirst64CharsOfUsername() {
        assertThat(AuditLogRepository.storable("a".repeat(100))).hasSize(64);
        assertThat(AuditLogRepository.storable("가".repeat(100))).isEqualTo("가".repeat(64));
        assertThat(AuditLogRepository.storable(null)).isNull();
    }

    @Test
    void removesCharactersThatCannotBeStored() {
        assertThat(AuditLogRepository.storable("a\0b\uD800c😀")).isEqualTo("abc😀");
    }
}
