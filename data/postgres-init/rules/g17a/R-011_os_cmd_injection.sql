-- R-011: OS Command Injection (G-17a · P1 · aws_waf · src_ip)
INSERT INTO detect.detect_rules (
  id, name, engine, source_types, condition, on_missing, priority, group_by, description
) VALUES (
  'R-011',
  'OS Command Injection',
  'simple',
  ARRAY['aws_waf'],
  $json${"any": [
    {"field": "url_path", "op": "regex", "value": "(?i)((;|\\||&&|`|%3b|%7c|%60)(\\s|%20)*(cat|id|whoami|uname|wget|curl|sh|bash|nc|python|perl)\\b|\\$\\([^)]+\\)|--exec=(`|%60)?)"},
    {"field": "url_query", "op": "regex", "value": "(?i)((;|\\||&&|`|%3b|%7c|%60)(\\s|%20)*(cat|id|whoami|uname|wget|curl|sh|bash|nc|python|perl)\\b|\\$\\([^)]+\\)|--exec=(`|%60)?)"},
    {"field": "http_headers", "op": "regex", "value": "(?i)((;|\\||&&|`|%3b|%7c|%60)(\\s|%20)*(cat|id|whoami|uname|wget|curl|sh|bash|nc|python|perl)\\b|\\$\\([^)]+\\)|--exec=(`|%60)?)"}
  ]}$json$::jsonb,
  'skip',
  'P1',
  'src_ip',
  'AWS WAF 웹 요청(URI·Args·Headers) 내 OS 명령어 주입 시도 탐지'
)
ON CONFLICT (id) DO NOTHING;
