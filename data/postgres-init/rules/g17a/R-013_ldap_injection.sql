-- R-013: LDAP Injection (G-17a · P2 · aws_waf · src_ip)
INSERT INTO detect.detect_rules (
  id, name, engine, source_types, condition, on_missing, priority, group_by, description
) VALUES (
  'R-013',
  'LDAP Injection',
  'simple',
  ARRAY['aws_waf'],
  $json${"any": [
    {"field": "url_query", "op": "regex", "value": "(?i)(\\)\\s*\\([|&!]\\s*\\(|\\(\\*\\)\\s*\\(|%29\\s*%28(%7c|%26|%21)%28|\\)\\(\\w+=\\*\\))"},
    {"field": "http_headers", "op": "regex", "value": "(?i)(\\)\\s*\\([|&!]\\s*\\(|\\(\\*\\)\\s*\\(|%29\\s*%28(%7c|%26|%21)%28|\\)\\(\\w+=\\*\\))"}
  ]}$json$::jsonb,
  'skip',
  'P2',
  'src_ip',
  'AWS WAF 웹 요청(Args·Headers) 내 LDAP 필터 주입 구문 탐지'
)
ON CONFLICT (id) DO NOTHING;
