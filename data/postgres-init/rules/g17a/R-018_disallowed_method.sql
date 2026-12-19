-- R-018: 비허용 HTTP Method (G-17a · P3 · aws_waf · src_ip)
INSERT INTO detect.detect_rules (
  id, name, engine, source_types, condition, on_missing, priority, group_by, description
) VALUES (
  'R-018',
  '비허용 HTTP Method',
  'simple',
  ARRAY['aws_waf'],
  $json${"all": [
    {"field": "http_method", "op": "not_in", "value": ["GET", "POST", "PUT", "DELETE", "PATCH", "OPTIONS", "HEAD"]}
  ]}$json$::jsonb,
  'skip',
  'P3',
  'src_ip',
  'AWS WAF 웹 요청 중 허용되지 않은 HTTP 메서드(TRACE·CONNECT·PROPFIND 등) 사용 탐지'
)
ON CONFLICT (id) DO NOTHING;
