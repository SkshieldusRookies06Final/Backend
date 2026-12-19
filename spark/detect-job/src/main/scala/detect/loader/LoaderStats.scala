package detect.loader

/** 로더가 지금까지 한 일의 숫자 요약 — 로그 · 테스트에서 "얼마나 자주 다시 읽고, 바뀌고, 끊겼나"를 본다. */
final case class LoaderStats(reloads: Long, signatureChanges: Long, unreachableAlarms: Long)
