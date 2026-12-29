-- R-007: XSS (G-17a · P2 · aws_waf · src_ip)
-- [2026-12-29 보완] 이벤트 핸들러/함수/태그 인코딩(onerror%3Dprompt%281%29 등) 추가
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
    {"field": "http_headers", "op": "regex", "value": "(?i)(<\\s*script|%3c\\s*script|</\\s*script\\s*>|javascript\\s*:|on(error|load|mouseover|focus|click)\\s*=|alert(\\?\\.)?\\s*(\\(|%28)|document(\\?\\.)?\\.cookie)"},
    {"field": "url_path", "op": "regex", "value": "(?i)(?:(?:<|%(?:25)*3c)(?:[\\s+]|%(?:25)*(?:20|09|0[a-d]|2b))*(?:/|%(?:25)*2f)?script\\b|javascript(?:[\\s+]|%(?:25)*(?:20|09|0[a-d]|2b))*(?::|%(?:25)*3a)|(?:\\b|%(?:25)*[0-9a-f]{2})on(?:error|load|mouseover|focus|click|toggle|start|animationend)(?:[\\s+]|%(?:25)*(?:20|09|0[a-d]|2b))*(?:=|%(?:25)*3d)|(?:\\b|%(?:25)*[0-9a-f]{2})(?:alert|prompt|confirm)(?:\\?\\.)?(?:[\\s+]|%(?:25)*(?:20|09|0[a-d]|2b))*(?:\\(|%(?:25)*28))"},
    {"field": "url_query", "op": "regex", "value": "(?i)(?:(?:<|%(?:25)*3c)(?:[\\s+]|%(?:25)*(?:20|09|0[a-d]|2b))*(?:/|%(?:25)*2f)?script\\b|javascript(?:[\\s+]|%(?:25)*(?:20|09|0[a-d]|2b))*(?::|%(?:25)*3a)|(?:\\b|%(?:25)*[0-9a-f]{2})on(?:error|load|mouseover|focus|click|toggle|start|animationend)(?:[\\s+]|%(?:25)*(?:20|09|0[a-d]|2b))*(?:=|%(?:25)*3d)|(?:\\b|%(?:25)*[0-9a-f]{2})(?:alert|prompt|confirm)(?:\\?\\.)?(?:[\\s+]|%(?:25)*(?:20|09|0[a-d]|2b))*(?:\\(|%(?:25)*28))"},
    {"field": "http_headers", "op": "regex", "value": "(?i)(?:(?:<|%(?:25)*3c)(?:[\\s+]|%(?:25)*(?:20|09|0[a-d]|2b))*(?:/|%(?:25)*2f)?script\\b|javascript(?:[\\s+]|%(?:25)*(?:20|09|0[a-d]|2b))*(?::|%(?:25)*3a)|(?:\\b|%(?:25)*[0-9a-f]{2})on(?:error|load|mouseover|focus|click|toggle|start|animationend)(?:[\\s+]|%(?:25)*(?:20|09|0[a-d]|2b))*(?:=|%(?:25)*3d)|(?:\\b|%(?:25)*[0-9a-f]{2})(?:alert|prompt|confirm)(?:\\?\\.)?(?:[\\s+]|%(?:25)*(?:20|09|0[a-d]|2b))*(?:\\(|%(?:25)*28))"}
  ]}$json$::jsonb,
  'skip',
  'P2',
  'src_ip',
  'AWS WAF 웹 요청(URI·Args·Headers) 내 Cross-Site Scripting 구문 탐지'
)
ON CONFLICT (id) DO NOTHING;
