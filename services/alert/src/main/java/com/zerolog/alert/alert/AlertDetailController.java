package com.zerolog.alert.alert;

import com.zerolog.alert.alert.AlertStatusService.InvalidTransitionException;
import com.zerolog.alert.web.UserIdFilter;
import java.util.Optional;
import java.util.function.LongFunction;
import org.springframework.dao.DataAccessResourceFailureException;
import org.springframework.dao.RecoverableDataAccessException;
import org.springframework.dao.TransientDataAccessException;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.http.converter.HttpMessageNotReadableException;
import org.springframework.transaction.CannotCreateTransactionException;
import org.springframework.web.bind.annotation.ExceptionHandler;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PatchMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.RequestAttribute;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RestController;

/** 알림 하나 — 상세 `GET /alerts/{id}`(G19a-T-001)와 확인 `PATCH /alerts/{id}`(G19b-T-001). */
@RestController
public class AlertDetailController {

    private final AlertDetailRepository details;
    private final AlertStatusService statuses;

    public AlertDetailController(AlertDetailRepository details, AlertStatusService statuses) {
        this.details = details;
        this.statuses = statuses;
    }

    /**
     * 상세. 상태 · 담당 요원 · 상태 변경 이력을 바꾸지 않는다.
     * 없는 번호와 다른 요원이 맡은 ACK 알림은 똑같이 404다. 숫자가 아닌 번호도 없는 번호로 본다.
     */
    @GetMapping("/alerts/{id}")
    public ResponseEntity<?> detail(@PathVariable String id,
                                    @RequestAttribute(UserIdFilter.ATTRIBUTE) String userId) {
        return withId(id, number -> details.find(number, userId));
    }

    /**
     * 확인. 본문은 `{ "status": "ACK" }`이고 다른 필드는 무시한다. 바뀐 뒤의 상세를 돌려준다.
     * 종결(CLOSED)은 G19c-T-001이 더한다. 그때까지는 CLOSED도 400이다.
     */
    @PatchMapping("/alerts/{id}")
    public ResponseEntity<?> changeStatus(@PathVariable String id,
                                          @RequestBody(required = false) StatusChange change,
                                          @RequestAttribute(UserIdFilter.ATTRIBUTE) String userId) {
        if (change == null || !"ACK".equals(change.status())) {
            return invalidParam();
        }
        return withId(id, number -> statuses.acknowledge(number, userId));
    }

    private ResponseEntity<?> withId(String id, LongFunction<Optional<AlertDetail>> action) {
        long number;
        try {
            number = Long.parseLong(id);
        } catch (NumberFormatException e) {
            return notFound();
        }
        return action.apply(number).<ResponseEntity<?>>map(ResponseEntity::ok).orElseGet(this::notFound);
    }

    private ResponseEntity<ErrorBody> notFound() {
        return ResponseEntity.status(HttpStatus.NOT_FOUND).body(new ErrorBody("NOT_FOUND", "없는 알림입니다"));
    }

    private ResponseEntity<ErrorBody> invalidParam() {
        return ResponseEntity.status(HttpStatus.BAD_REQUEST)
                .body(new ErrorBody("INVALID_PARAM", "status는 ACK여야 합니다"));
    }

    /** 본문이 JSON이 아니다. */
    @ExceptionHandler(HttpMessageNotReadableException.class)
    ResponseEntity<ErrorBody> unreadableBody(HttpMessageNotReadableException e) {
        return invalidParam();
    }

    @ExceptionHandler(InvalidTransitionException.class)
    ResponseEntity<ErrorBody> invalidTransition(InvalidTransitionException e) {
        return ResponseEntity.status(HttpStatus.CONFLICT)
                .body(new ErrorBody("INVALID_TRANSITION", "지금 상태에서는 바꿀 수 없는 알림입니다"));
    }

    /**
     * PostgreSQL에 닿지 못한다. 임시 대역 — G07d-T-001의 ApiErrors가 develop에 들어오면 이 메서드를 지운다.
     * 트랜잭션을 시작하다 끊기면 CannotCreateTransactionException이 온다. 지울 때 ApiErrors가 그것도 503으로 받게 한다.
     */
    @ExceptionHandler({DataAccessResourceFailureException.class, TransientDataAccessException.class,
            RecoverableDataAccessException.class, CannotCreateTransactionException.class})
    ResponseEntity<ErrorBody> storeUnavailable(Exception e) {
        return ResponseEntity.status(HttpStatus.SERVICE_UNAVAILABLE)
                .body(new ErrorBody("STORE_UNAVAILABLE", "저장소에 닿지 못했습니다"));
    }

    record StatusChange(String status) {
    }

    record ErrorBody(String code, String message) {
    }
}
