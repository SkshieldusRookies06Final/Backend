-- R-012: Log4j RCE (G-17a · P1 · aws_waf · src_ip)
INSERT INTO detect.detect_rules (
  id, name, engine, source_types, condition, on_missing, priority, group_by, description
) VALUES (
  'R-012',
  'Log4j RCE',
  'simple',
  ARRAY['aws_waf'],
  $json${"any": [
    {"field": "url_path", "op": "regex", "value": "(?i)(\\$\\{(jndi|lower|upper|env|sys|ctx)\\s*:|%24%7b(jndi|lower|upper|env|sys|ctx)%3a)"},
    {"field": "url_query", "op": "regex", "value": "(?i)(\\$\\{(jndi|lower|upper|env|sys|ctx)\\s*:|%24%7b(jndi|lower|upper|env|sys|ctx)%3a)"},
    {"field": "http_headers", "op": "regex", "value": "(?i)(\\$\\{(jndi|lower|upper|env|sys|ctx)\\s*:|%24%7b(jndi|lower|upper|env|sys|ctx)%3a)"}
  ]}$json$::jsonb,
  'skip',
  'P1',
  'src_ip',
  'AWS WAF 웹 요청(URI·Args·Headers) 내 Log4j JNDI Lookup 공격 탐지'
)
ON CONFLICT (id) DO NOTHING;
