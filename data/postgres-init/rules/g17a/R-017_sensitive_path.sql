-- R-017: 민감 경로 접근 (G-17a · P3 · aws_waf · src_ip)
INSERT INTO detect.detect_rules (
  id, name, engine, source_types, condition, on_missing, priority, group_by, description
) VALUES (
  'R-017',
  '민감 경로 접근',
  'simple',
  ARRAY['aws_waf'],
  $json${"all": [
    {"field": "url_path", "op": "regex", "value": "(?i)(/\\.env\\b|/\\.git(/|$)|/\\.htaccess|/\\.aws(/|$)|/wp-admin(/|$)|/phpmyadmin(/|$)|/actuator(/|$)|/server-status(/|$)|/backup(/|$)|\\.(bak|sql|swp)$)"}
  ]}$json$::jsonb,
  'skip',
  'P3',
  'src_ip',
  'AWS WAF 웹 요청(URI) 내 설정·백업·관리자 등 민감 경로 접근 시도 탐지'
)
ON CONFLICT (id) DO NOTHING;
