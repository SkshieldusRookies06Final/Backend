package soc.auth.dto;

import com.fasterxml.jackson.annotation.JsonProperty;

/** 로그인 응답. expires_in은 초다. */
public record LoginResponse(@JsonProperty("access_token") String accessToken,
        @JsonProperty("token_type") String tokenType, @JsonProperty("expires_in") long expiresIn) {
}
