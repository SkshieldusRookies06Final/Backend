package soc.auth.dto;

import com.fasterxml.jackson.annotation.JsonProperty;

/** 가입 요청의 본문. */
public record SignupRequest(String username, String password, @JsonProperty("employee_key") String employeeKey) {
}
