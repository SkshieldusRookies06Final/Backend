-- R-022: 비정상 Origin 접근 (G-17a · P3 · aws_waf · src_ip)
INSERT INTO detect.detect_rules (
  id, name, engine, source_types, condition, on_missing, priority, group_by, description
) VALUES (
  'R-022',
  '비정상 Origin 접근',
  'simple',
  ARRAY['aws_waf'],
  $json${"all": [
    {"field": "http_method", "op": "in", "value": ["POST", "PUT", "DELETE", "PATCH"]},
    {"field": "http_headers", "op": "regex", "value": "(?im)^origin:\\s*\\S"},
    {"field": "http_headers", "op": "not_regex", "value": "(?im)^origin:\\s*https?://(juice-shop|localhost|127\\.0\\.0\\.1|[a-z0-9-]+\\.ap-northeast-2\\.elb\\.amazonaws\\.com)(:\\d+)?$"}
  ]}$json$::jsonb,
  'skip',
  'P3',
  'src_ip',
  'AWS WAF 상태 변경 요청의 Origin 헤더가 허용 출처(ALB·로컬 테스트) 외의 값인 경우 탐지'
)
ON CONFLICT (id) DO NOTHING;
