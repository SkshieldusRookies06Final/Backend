package soc.auth.dto;

import java.time.Instant;

import com.fasterxml.jackson.annotation.JsonProperty;

/** 가입 응답. 비밀번호 · 해시 · 사원인증키는 싣지 않는다. */
public record SignupResponse(String username, @JsonProperty("created_at") Instant createdAt) {
}
