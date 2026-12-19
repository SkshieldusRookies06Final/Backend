-- R-007: XSS (G-17a · P2 · aws_waf · src_ip)
INSERT INTO detect.detect_rules (
  id, name, engine, source_types, condition, on_missing, priority, group_by, description
) VALUES (
  'R-007',
  'XSS',
  'simple',
  ARRAY['aws_waf'],
  $json${"any": [
    {"field": "url_path", "op": "regex", "value": "(?i)(<\\s*script|%3c\\s*script|</\\s*script\\s*>|javascript\\s*:|on(error|load|mouseover|focus|click)\\s*=|alert(\\?\\.)?\\s*(\\(|%28)|document(\\?\\.)?\\.cookie)"},
    {"field": "url_query", "op": "regex", "value": "(?i)(<\\s*script|%3c\\s*script|</\\s*script\\s*>|javascript\\s*:|on(error|load|mouseover|focus|click)\\s*=|alert(\\?\\.)?\\s*(\\(|%28)|document(\\?\\.)?\\.cookie)"},
    {"field": "http_headers", "op": "regex", "value": "(?i)(<\\s*script|%3c\\s*script|</\\s*script\\s*>|javascript\\s*:|on(error|load|mouseover|focus|click)\\s*=|alert(\\?\\.)?\\s*(\\(|%28)|document(\\?\\.)?\\.cookie)"}
  ]}$json$::jsonb,
  'skip',
  'P2',
  'src_ip',
  'AWS WAF 웹 요청(URI·Args·Headers) 내 Cross-Site Scripting 구문 탐지'
)
ON CONFLICT (id) DO NOTHING;
