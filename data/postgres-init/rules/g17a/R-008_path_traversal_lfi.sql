-- R-008: Path Traversal · LFI (G-17a · P2 · aws_waf · src_ip)
-- [2026-12-29 보완] 단일·이중 인코딩 경로 탐색(..%252f, %2Fetc%2Fpasswd 등) 추가
INSERT INTO detect.detect_rules (
  id, name, engine, source_types, condition, on_missing, priority, group_by, description
) VALUES (
  'R-008',
  'Path Traversal · LFI',
  'simple',
  ARRAY['aws_waf'],
  $json${"any": [
    {"field": "url_path", "op": "regex", "value": "(?i)((\\.\\.|%2e%2e)(/|\\\\|%2f|%5c)|/etc/(passwd|shadow)|boot\\.ini|win\\.ini|/proc/self/)"},
    {"field": "url_query", "op": "regex", "value": "(?i)((\\.\\.|%2e%2e)(/|\\\\|%2f|%5c)|/etc/(passwd|shadow)|boot\\.ini|win\\.ini|/proc/self/)"},
    {"field": "url_path", "op": "regex", "value": "(?i)(?:(?:\\.|%(?:25)*2e){2}(?:/|\\\\|%(?:25)*(?:2f|5c))|(?:/|\\\\|%(?:25)*(?:2f|5c))etc(?:/|\\\\|%(?:25)*(?:2f|5c))(?:passwd|shadow)|(?:/|\\\\|%(?:25)*(?:2f|5c))proc(?:/|\\\\|%(?:25)*(?:2f|5c))self(?:/|\\\\|%(?:25)*(?:2f|5c)))"},
    {"field": "url_query", "op": "regex", "value": "(?i)(?:(?:\\.|%(?:25)*2e){2}(?:/|\\\\|%(?:25)*(?:2f|5c))|(?:/|\\\\|%(?:25)*(?:2f|5c))etc(?:/|\\\\|%(?:25)*(?:2f|5c))(?:passwd|shadow)|(?:/|\\\\|%(?:25)*(?:2f|5c))proc(?:/|\\\\|%(?:25)*(?:2f|5c))self(?:/|\\\\|%(?:25)*(?:2f|5c)))"}
  ]}$json$::jsonb,
  'skip',
  'P2',
  'src_ip',
  'AWS WAF 웹 요청(URI·Args) 내 경로 탐색 및 로컬 파일 포함(LFI) 시도 탐지'
)
ON CONFLICT (id) DO NOTHING;
