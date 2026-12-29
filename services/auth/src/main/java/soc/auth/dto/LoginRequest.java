package soc.auth.dto;

/** 로그인 요청의 본문. */
public record LoginRequest(String username, String password) {
}
