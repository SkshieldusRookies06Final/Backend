-- R-020: 비정상 Host 접근 (G-17a · P3 · aws_waf · src_ip)
INSERT INTO detect.detect_rules (
  id, name, engine, source_types, condition, on_missing, priority, group_by, description
) VALUES (
  'R-020',
  '비정상 Host 접근',
  'simple',
  ARRAY['aws_waf'],
  $json${"all": [
    {"field": "http_headers", "op": "regex", "value": "(?im)^host:\\s*\\S"},
    {"field": "http_headers", "op": "not_regex", "value": "(?im)^host:\\s*(juice-shop|localhost|127\\.0\\.0\\.1|[a-z0-9-]+\\.ap-northeast-2\\.elb\\.amazonaws\\.com)(:\\d+)?$"}
  ]}$json$::jsonb,
  'skip',
  'P3',
  'src_ip',
  'AWS WAF 웹 요청 Host 헤더가 허용 도메인(ALB·로컬 테스트) 외의 비정상 값인 경우 탐지'
)
ON CONFLICT (id) DO NOTHING;
