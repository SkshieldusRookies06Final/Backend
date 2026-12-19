-- R-016: SSI Injection (G-17a · P1 · aws_waf · src_ip)
INSERT INTO detect.detect_rules (
  id, name, engine, source_types, condition, on_missing, priority, group_by, description
) VALUES (
  'R-016',
  'SSI Injection',
  'simple',
  ARRAY['aws_waf'],
  $json${"any": [
    {"field": "url_path", "op": "regex", "value": "(?i)((<!--|%3c!--)\\s*#(exec|include|echo|config|flastmod|fsize)\\b)"},
    {"field": "url_query", "op": "regex", "value": "(?i)((<!--|%3c!--)\\s*#(exec|include|echo|config|flastmod|fsize)\\b)"}
  ]}$json$::jsonb,
  'skip',
  'P1',
  'src_ip',
  'AWS WAF 웹 요청(URI·Args) 내 Server-Side Includes(SSI) 주입 탐지'
)
ON CONFLICT (id) DO NOTHING;
