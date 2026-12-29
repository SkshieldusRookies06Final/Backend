package soc.auth.controller;

import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.content;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import java.time.Instant;

import org.junit.jupiter.api.Test;
import org.springframework.http.MediaType;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.setup.MockMvcBuilders;

import soc.auth.exception.ApiErrors;
import soc.auth.service.SignupService;
import soc.auth.service.TokenIssuer;

class AuthControllerTest {

    final SignupService signupService = mock();
    final TokenIssuer tokens = new TokenIssuer("0123456789abcdef".repeat(4), 60);
    final MockMvc mvc = MockMvcBuilders
            .standaloneSetup(new AuthController(signupService, mock(), tokens))
            .setControllerAdvice(new ApiErrors()).build();

    @Test
    void signupResponseContainsOnlyUsernameAndCreatedAt() throws Exception {
        when(signupService.signup("10.0.0.1", "analyst1", "Passw0rd!", "key"))
                .thenReturn(Instant.parse("2026-12-14T01:00:00Z"));
        mvc.perform(post("/auth/signup").header("X-Client-Ip", "10.0.0.1").contentType(MediaType.APPLICATION_JSON)
                        .content("{\"username\":\"analyst1\",\"password\":\"Passw0rd!\",\"employee_key\":\"key\"}"))
                .andExpect(status().isCreated())
                .andExpect(content().json("{\"username\":\"analyst1\",\"created_at\":\"2026-12-14T01:00:00Z\"}",
                        org.springframework.test.json.JsonCompareMode.STRICT));
    }

    @Test
    void rejectsRequestThatBypassedGateway() throws Exception {
        for (String path : new String[] {"/auth/signup", "/auth/login"}) {
            mvc.perform(post(path).contentType(MediaType.APPLICATION_JSON).content("{}"))
                    .andExpect(status().isBadRequest()).andExpect(jsonPath("$.code").value("INVALID_PARAM"));
        }
        mvc.perform(get("/auth/me"))
                .andExpect(status().isUnauthorized()).andExpect(jsonPath("$.code").value("UNAUTHORIZED"));
    }

    @Test
    void meReturnsXUserIdAsIs() throws Exception {
        mvc.perform(get("/auth/me").header("X-User-Id", "analyst1"))
                .andExpect(status().isOk()).andExpect(jsonPath("$.username").value("analyst1"));
    }

    @Test
    void springRejectionsUseCommonErrorShape() throws Exception {
        mvc.perform(get("/auth/none"))
                .andExpect(status().isNotFound()).andExpect(jsonPath("$.code").value("NOT_FOUND"));
        mvc.perform(get("/auth/signup")) // 받지 않는 메서드
                .andExpect(status().isBadRequest()).andExpect(jsonPath("$.code").value("INVALID_PARAM"));
        mvc.perform(post("/auth/signup").contentType(MediaType.TEXT_PLAIN).content("x")) // 받지 않는 형식
                .andExpect(status().isBadRequest()).andExpect(jsonPath("$.code").value("INVALID_PARAM"));
    }

    @Test
    void unexpectedErrorHidesCause() throws Exception {
        when(signupService.signup("10.0.0.1", null, null, null)).thenThrow(new IllegalStateException("inner detail"));
        mvc.perform(post("/auth/signup").header("X-Client-Ip", "10.0.0.1").accept(MediaType.TEXT_HTML)
                        .contentType(MediaType.APPLICATION_JSON).content("{}"))
                .andExpect(status().isInternalServerError())
                .andExpect(content().json("{\"code\":\"INTERNAL_ERROR\",\"message\":\"서버에서 오류가 났습니다\"}",
                        org.springframework.test.json.JsonCompareMode.STRICT));
    }
}
