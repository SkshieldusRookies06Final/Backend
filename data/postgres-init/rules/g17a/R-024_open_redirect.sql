-- R-024: 비허용 외부 리다이렉트 (G-17a · P2 · aws_waf · src_ip)
INSERT INTO detect.detect_rules (
  id, name, engine, source_types, condition, on_missing, priority, group_by, description
) VALUES (
  'R-024',
  '비허용 외부 리다이렉트',
  'simple',
  ARRAY['aws_waf'],
  $json${"any": [
    {"field": "url_path", "op": "regex", "value": "(?i)(redirect|next|return|returnurl|to|dest|target)=(https?(:|%3a)(//|%2f%2f)|//|%2f%2f)"},
    {"field": "url_query", "op": "regex", "value": "(?i)(redirect|next|return|returnurl|to|dest|target)=(https?(:|%3a)(//|%2f%2f)|//|%2f%2f)"}
  ]}$json$::jsonb,
  'skip',
  'P2',
  'src_ip',
  'AWS WAF 웹 요청(URI·Args) 내 외부 도메인 리다이렉트 파라미터 주입 시도 탐지'
)
ON CONFLICT (id) DO NOTHING;
