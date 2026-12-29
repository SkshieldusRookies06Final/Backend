-- R-015: CRLF Injection (G-17a · P2 · aws_waf · src_ip)
-- [2026-12-29 보완] 이중 인코딩 CRLF(%250d%250a 등) 탐지 추가
INSERT INTO detect.detect_rules (
  id, name, engine, source_types, condition, on_missing, priority, group_by, description
) VALUES (
  'R-015',
  'CRLF Injection',
  'simple',
  ARRAY['aws_waf'],
  $json${"any": [
    {"field": "url_path", "op": "regex", "value": "(?i)(%0d%0a|%0d|%0a|%e5%98%8d|%e5%98%8a).{0,40}(set-cookie|location|content-length|http/|x-forwarded-)"},
    {"field": "url_query", "op": "regex", "value": "(?i)(%0d%0a|%0d|%0a|%e5%98%8d|%e5%98%8a).{0,40}(set-cookie|location|content-length|http/|x-forwarded-)"},
    {"field": "url_path", "op": "regex", "value": "(?i)(?:%(?:25)+0d%(?:25)+0a|%(?:25)*(?:0d|0a).{0,40}(?:set-cookie|location|content-length|content-type|http/|x-forwarded-))"},
    {"field": "url_query", "op": "regex", "value": "(?i)(?:%(?:25)+0d%(?:25)+0a|%(?:25)*(?:0d|0a).{0,40}(?:set-cookie|location|content-length|content-type|http/|x-forwarded-))"}
  ]}$json$::jsonb,
  'skip',
  'P2',
  'src_ip',
  'AWS WAF 웹 요청(URI·Args) 내 CRLF 응답 분할·헤더 주입 시도 탐지'
)
ON CONFLICT (id) DO NOTHING;
