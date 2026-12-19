-- R-021: 비정상 JWT 탐지 (G-17a · P2 · aws_waf · src_ip)
INSERT INTO detect.detect_rules (
  id, name, engine, source_types, condition, on_missing, priority, group_by, description
) VALUES (
  'R-021',
  '비정상 JWT 탐지',
  'simple',
  ARRAY['aws_waf'],
  $json${"all": [
    {"field": "http_headers", "op": "regex", "value": "(?m)^(?i:authorization:\\s*bearer\\s+)(eyJ[A-Za-z0-9_-]*\\.eyJ[A-Za-z0-9_-]*\\.\\s*$|eyJhbGciOiJub25l|[^.\\s]+$)"}
  ]}$json$::jsonb,
  'skip',
  'P2',
  'src_ip',
  'AWS WAF 웹 요청 Authorization Bearer 헤더 내 alg:none·서명 누락·비정상 형식 JWT 탐지'
)
ON CONFLICT (id) DO NOTHING;
