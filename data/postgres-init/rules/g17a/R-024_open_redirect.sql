-- R-024: 비허용 외부 리다이렉트 (G-17a · P2 · aws_waf · src_ip)
-- [2026-12-29 보완]
--   1) 파라미터 이름 앞 경계((?:^|[?&/;])) 추가로 `photo=https://` 부분 일치 오탐 차단
--   2) G-06a 1단계 중첩(all + any + not_regex)으로 Juice Shop 공식 GitHub 단독 링크
--      (`/redirect?to=https://github.com/juice-shop/juice-shop`) 오탐 제외
INSERT INTO detect.detect_rules (
  id, name, engine, source_types, condition, on_missing, priority, group_by, description
) VALUES (
  'R-024',
  '비허용 외부 리다이렉트',
  'simple',
  ARRAY['aws_waf'],
  $json${"all": [
    {"any": [
      {"field": "url_path", "op": "regex", "value": "(?i)(?:^|[?&/;])(redirect|next|return|returnurl|to|dest|target)=(?:https?(?::|%(?:25)*3a)(?://|%(?:25)*2f%(?:25)*2f)|//|%(?:25)*2f%(?:25)*2f)"},
      {"field": "url_query", "op": "regex", "value": "(?i)(?:^|[?&/;])(redirect|next|return|returnurl|to|dest|target)=(?:https?(?::|%(?:25)*3a)(?://|%(?:25)*2f%(?:25)*2f)|//|%(?:25)*2f%(?:25)*2f)"}
    ]},
    {"any": [
      {"field": "url_query", "op": "not_regex", "value": "(?i)^(?:redirect|next|return|returnurl|to|dest|target)=https?(?::|%(?:25)*3a)(?://|%(?:25)*2f%(?:25)*2f)github\\.com/juice-shop/juice-shop(?:/[a-z0-9_./-]*)?$"},
      {"field": "url_path", "op": "regex", "value": "(?i)(?:^|[?&/;])(redirect|next|return|returnurl|to|dest|target)=(?:https?(?::|%(?:25)*3a)(?://|%(?:25)*2f%(?:25)*2f)|//|%(?:25)*2f%(?:25)*2f)"}
    ]}
  ]}$json$::jsonb,
  'skip',
  'P2',
  'src_ip',
  'AWS WAF 웹 요청(URI·Args) 내 외부 도메인 리다이렉트 파라미터 주입 시도 탐지'
)
ON CONFLICT (id) DO NOTHING;
