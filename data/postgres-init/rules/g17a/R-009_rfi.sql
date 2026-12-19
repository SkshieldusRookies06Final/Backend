-- R-009: RFI (G-17a · P1 · aws_waf · src_ip)
INSERT INTO detect.detect_rules (
  id, name, engine, source_types, condition, on_missing, priority, group_by, description
) VALUES (
  'R-009',
  'RFI',
  'simple',
  ARRAY['aws_waf'],
  $json${"all": [
    {"field": "url_query", "op": "regex", "value": "(?i)((^|&)(file|page|include|path|load|template|src|doc)=(https?|ftp|php|data)(:|%3a)(//|%2f%2f)|php://(input|filter)|data://text/)"}
  ]}$json$::jsonb,
  'skip',
  'P1',
  'src_ip',
  'AWS WAF 웹 요청(Args) 내 원격 파일 포함(RFI) 시도 탐지'
)
ON CONFLICT (id) DO NOTHING;
