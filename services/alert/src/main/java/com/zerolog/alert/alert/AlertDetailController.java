package com.zerolog.alert.alert;

import com.zerolog.alert.web.UserIdFilter;
import org.springframework.dao.DataAccessResourceFailureException;
import org.springframework.dao.RecoverableDataAccessException;
import org.springframework.dao.TransientDataAccessException;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.ExceptionHandler;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.RequestAttribute;
import org.springframework.web.bind.annotation.RestController;

/** 알림 상세 `GET /alerts/{id}`(G19a-T-001). 상태 · 담당 요원 · 상태 변경 이력을 바꾸지 않는다. */
@RestController
public class AlertDetailController {

    private final AlertDetailRepository details;

    public AlertDetailController(AlertDetailRepository details) {
        this.details = details;
    }

    /** 없는 번호와 다른 요원이 맡은 ACK 알림은 똑같이 404다. 숫자가 아닌 번호도 없는 번호로 본다. */
    @GetMapping("/alerts/{id}")
    public ResponseEntity<?> detail(@PathVariable String id,
                                    @RequestAttribute(UserIdFilter.ATTRIBUTE) String userId) {
        long number;
        try {
            number = Long.parseLong(id);
        } catch (NumberFormatException e) {
            return notFound();
        }
        return details.find(number, userId).<ResponseEntity<?>>map(ResponseEntity::ok).orElseGet(this::notFound);
    }

    private ResponseEntity<ErrorBody> notFound() {
        return ResponseEntity.status(HttpStatus.NOT_FOUND).body(new ErrorBody("NOT_FOUND", "없는 알림입니다"));
    }

    /** PostgreSQL에 닿지 못한다. 임시 대역 — G07d-T-001의 ApiErrors가 develop에 들어오면 이 메서드를 지운다. */
    @ExceptionHandler({DataAccessResourceFailureException.class, TransientDataAccessException.class,
            RecoverableDataAccessException.class})
    ResponseEntity<ErrorBody> storeUnavailable(Exception e) {
        return ResponseEntity.status(HttpStatus.SERVICE_UNAVAILABLE)
                .body(new ErrorBody("STORE_UNAVAILABLE", "저장소에 닿지 못했습니다"));
    }

    record ErrorBody(String code, String message) {
    }
}
