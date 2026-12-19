-- R-019: 악성 스캐너 접근 의심 (G-17a · P3 · aws_waf · src_ip)
INSERT INTO detect.detect_rules (
  id, name, engine, source_types, condition, on_missing, priority, group_by, description
) VALUES (
  'R-019',
  '악성 스캐너 접근 의심',
  'simple',
  ARRAY['aws_waf'],
  $json${"any": [
    {"field": "user_agent", "op": "regex", "value": "(?i)(sqlmap|nikto|nmap|masscan|nuclei|gobuster|dirbuster|wfuzz|ffuf|acunetix|nessus|burpcollaborator|gotestwaf)"},
    {"field": "http_headers", "op": "regex", "value": "(?im)^user-agent:\\s*.*(sqlmap|nikto|nmap|masscan|nuclei|gobuster|dirbuster|wfuzz|ffuf|acunetix|nessus|burpcollaborator|gotestwaf)"}
  ]}$json$::jsonb,
  'skip',
  'P3',
  'src_ip',
  'AWS WAF 웹 요청 User-Agent 내 알려진 스캐너·공격 도구 시그니처 탐지'
)
ON CONFLICT (id) DO NOTHING;
