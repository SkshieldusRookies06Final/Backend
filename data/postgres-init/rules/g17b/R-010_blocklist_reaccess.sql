-- R-010: 차단 IP 재접근 (G-17b · P2 · aws_waf · src_ip)
-- 정본: Document/docs/stories/G-17b.md, Document/docs/stories/G-13c.md, ADR-125
-- G-06a 엔진 계약상 배열 필드(rule_labels) 연산자는 prefix만 허용한다.
INSERT INTO detect.detect_rules (
  id, name, engine, source_types, condition, on_missing, priority, group_by, description
) VALUES (
  'R-010',
  '차단 IP 재접근',
  'simple',
  ARRAY['aws_waf'],
  $json${"all": [
    {"field": "action", "op": "equal", "value": "deny"},
    {"field": "rule_labels", "op": "prefix", "value": "soc:blocklist"}
  ]}$json$::jsonb,
  'skip',
  'P2',
  'src_ip',
  'AWS WAF 차단(deny) 기록 중 G-13 정규화가 차단 IP 목록 표시(soc:blocklist)를 붙인 재접근 탐지'
)
ON CONFLICT (id) DO NOTHING;
