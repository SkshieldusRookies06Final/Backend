package com.zerolog.alert.alert;

import java.util.List;

/**
 * 목록 응답 `{ "items": [...], "total": N }`.
 * `total`은 상한(100건)을 적용하기 전의 수다(G-07 "목록").
 */
public record AlertPage(List<AlertView> items, long total) {
}
