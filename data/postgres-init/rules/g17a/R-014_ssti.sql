-- R-014: SSTI (G-17a · P1 · aws_waf · src_ip)
INSERT INTO detect.detect_rules (
  id, name, engine, source_types, condition, on_missing, priority, group_by, description
) VALUES (
  'R-014',
  'SSTI',
  'simple',
  ARRAY['aws_waf'],
  $json${"any": [
    {"field": "url_path", "op": "regex", "value": "(?i)(\\{\\{[^}]{0,120}(__class__|__mro__|__subclasses__|config|self|\\d+\\s*\\*\\s*\\d+)[^}]{0,120}\\}\\}|\\$\\{\\s*\\d+\\s*\\*\\s*\\d+\\s*\\}|<#assign\\b)"},
    {"field": "url_query", "op": "regex", "value": "(?i)(\\{\\{[^}]{0,120}(__class__|__mro__|__subclasses__|config|self|\\d+\\s*\\*\\s*\\d+)[^}]{0,120}\\}\\}|\\$\\{\\s*\\d+\\s*\\*\\s*\\d+\\s*\\}|<#assign\\b)"},
    {"field": "http_headers", "op": "regex", "value": "(?i)(\\{\\{[^}]{0,120}(__class__|__mro__|__subclasses__|config|self|\\d+\\s*\\*\\s*\\d+)[^}]{0,120}\\}\\}|\\$\\{\\s*\\d+\\s*\\*\\s*\\d+\\s*\\}|<#assign\\b)"}
  ]}$json$::jsonb,
  'skip',
  'P1',
  'src_ip',
  'AWS WAF 웹 요청(URI·Args·Headers) 내 Server-Side Template Injection 탐지'
)
ON CONFLICT (id) DO NOTHING;
