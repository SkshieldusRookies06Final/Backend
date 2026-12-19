-- R-023: NoSQL Injection (G-17a · P2 · aws_waf · src_ip)
INSERT INTO detect.detect_rules (
  id, name, engine, source_types, condition, on_missing, priority, group_by, description
) VALUES (
  'R-023',
  'NoSQL Injection',
  'simple',
  ARRAY['aws_waf'],
  $json${"any": [
    {"field": "url_path", "op": "regex", "value": "(?i)(\\$(ne|gt|gte|lt|lte|regex|where|exists)\\b|%24(ne|gt|gte|lt|lte|regex|where|exists)\\b|db\\.[a-z0-9_]+\\.(find|insert|drop|remove)\\()"},
    {"field": "url_query", "op": "regex", "value": "(?i)(\\$(ne|gt|gte|lt|lte|regex|where|exists)\\b|%24(ne|gt|gte|lt|lte|regex|where|exists)\\b|db\\.[a-z0-9_]+\\.(find|insert|drop|remove)\\()"}
  ]}$json$::jsonb,
  'skip',
  'P2',
  'src_ip',
  'AWS WAF 웹 요청(URI·Args) 내 NoSQL 연산자·쿼리 주입 시도 탐지'
)
ON CONFLICT (id) DO NOTHING;
