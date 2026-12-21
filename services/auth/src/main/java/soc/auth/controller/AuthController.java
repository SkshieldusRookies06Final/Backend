package soc.auth.controller;

import java.time.Instant;

import org.springframework.http.HttpStatus;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestHeader;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.ResponseStatus;
import org.springframework.web.bind.annotation.RestController;

import soc.auth.dto.SignupRequest;
import soc.auth.dto.SignupResponse;
import soc.auth.exception.ApiException;
import soc.auth.service.SignupService;

/** 게이트웨이가 /api를 떼고 보내므로 경로는 /auth로 시작한다. */
@RestController
@RequestMapping("/auth")
public class AuthController {

    private static final String CLIENT_IP = "X-Client-Ip";

    private final SignupService signupService;

    public AuthController(SignupService signupService) {
        this.signupService = signupService;
    }

    @PostMapping("/signup")
    @ResponseStatus(HttpStatus.CREATED)
    SignupResponse signup(@RequestHeader(name = CLIENT_IP, required = false) String clientIp,
            @RequestBody SignupRequest body) {
        requireClientIp(clientIp);
        Instant createdAt = signupService.signup(clientIp, body.username(), body.password(), body.employeeKey());
        return new SignupResponse(body.username(), createdAt);
    }

    /** 게이트웨이를 거친 요청에는 늘 있다. 없으면 서비스를 바로 부른 요청이다. */
    private static void requireClientIp(String clientIp) {
        if (clientIp == null || clientIp.isBlank()) {
            throw ApiException.invalidParam("X-Client-Ip가 없습니다");
        }
    }
}
