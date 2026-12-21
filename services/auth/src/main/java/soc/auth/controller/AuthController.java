package soc.auth.controller;

import java.time.Instant;

import org.springframework.http.HttpStatus;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestHeader;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.ResponseStatus;
import org.springframework.web.bind.annotation.RestController;

import soc.auth.dto.LoginRequest;
import soc.auth.dto.LoginResponse;
import soc.auth.dto.MeResponse;
import soc.auth.dto.SignupRequest;
import soc.auth.dto.SignupResponse;
import soc.auth.exception.ApiException;
import soc.auth.service.LoginService;
import soc.auth.service.SignupService;
import soc.auth.service.TokenIssuer;

/** 게이트웨이가 /api를 떼고 보내므로 경로는 /auth로 시작한다. */
@RestController
@RequestMapping("/auth")
public class AuthController {

    private static final String CLIENT_IP = "X-Client-Ip";
    private static final String USER_ID = "X-User-Id";

    private final SignupService signupService;
    private final LoginService loginService;
    private final TokenIssuer tokens;

    public AuthController(SignupService signupService, LoginService loginService, TokenIssuer tokens) {
        this.signupService = signupService;
        this.loginService = loginService;
        this.tokens = tokens;
    }

    @PostMapping("/signup")
    @ResponseStatus(HttpStatus.CREATED)
    SignupResponse signup(@RequestHeader(name = CLIENT_IP, required = false) String clientIp,
            @RequestBody SignupRequest body) {
        requireClientIp(clientIp);
        Instant createdAt = signupService.signup(clientIp, body.username(), body.password(), body.employeeKey());
        return new SignupResponse(body.username(), createdAt);
    }

    @PostMapping("/login")
    LoginResponse login(@RequestHeader(name = CLIENT_IP, required = false) String clientIp,
            @RequestBody LoginRequest body) {
        requireClientIp(clientIp);
        loginService.login(clientIp, body.username(), body.password());
        return new LoginResponse(tokens.issue(body.username()), "Bearer", tokens.lifetime().toSeconds());
    }

    /** 토큰의 주인. 게이트웨이가 토큰을 확인하고 붙인 X-User-Id를 그대로 믿는다. 토큰을 다시 풀지 않는다. */
    @GetMapping("/me")
    MeResponse me(@RequestHeader(name = USER_ID, required = false) String userId) {
        if (userId == null || userId.isBlank()) {
            throw ApiException.unauthorized();
        }
        return new MeResponse(userId);
    }

    /** 게이트웨이를 거친 요청에는 늘 있다. 없으면 서비스를 바로 부른 요청이다. */
    private static void requireClientIp(String clientIp) {
        if (clientIp == null || clientIp.isBlank()) {
            throw ApiException.invalidParam("X-Client-Ip가 없습니다");
        }
    }
}
