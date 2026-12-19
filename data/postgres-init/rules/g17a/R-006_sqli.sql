-- R-006: SQL Injection (G-17a · P2 · aws_waf · src_ip)
INSERT INTO detect.detect_rules (
  id, name, engine, source_types, condition, on_missing, priority, group_by, description
) VALUES (
  'R-006',
  'SQL Injection',
  'simple',
  ARRAY['aws_waf'],
  $json${"any": [
    {"field": "url_path", "op": "regex", "value": "(?i)(union(\\s|%20|%2b|\\+)+(all(\\s|%20|%2b|\\+)+)?select|select(\\s|%20)+.+(\\s|%20)+from|sleep\\s*\\(|benchmark\\s*\\(|waitfor(\\s|%20)+delay|('|%27)(\\s|%20)*(or|and)(\\s|%20)*['\"0-9]+\\s*=\\s*['\"0-9]+|information_schema)"},
    {"field": "url_query", "op": "regex", "value": "(?i)(union(\\s|%20|%2b|\\+)+(all(\\s|%20|%2b|\\+)+)?select|select(\\s|%20)+.+(\\s|%20)+from|sleep\\s*\\(|benchmark\\s*\\(|waitfor(\\s|%20)+delay|('|%27)(\\s|%20)*(or|and)(\\s|%20)*['\"0-9]+\\s*=\\s*['\"0-9]+|information_schema)"},
    {"field": "http_headers", "op": "regex", "value": "(?i)(union(\\s|%20|%2b|\\+)+(all(\\s|%20|%2b|\\+)+)?select|select(\\s|%20)+.+(\\s|%20)+from|sleep\\s*\\(|benchmark\\s*\\(|waitfor(\\s|%20)+delay|('|%27)(\\s|%20)*(or|and)(\\s|%20)*['\"0-9]+\\s*=\\s*['\"0-9]+|information_schema)"}
  ]}$json$::jsonb,
  'skip',
  'P2',
  'src_ip',
  'AWS WAF 웹 요청(URI·Args·Headers) 내 SQL Injection 구문 탐지'
)
ON CONFLICT (id) DO NOTHING;
