-- R-020: 비정상 Host 접근 (G-17a · P3 · aws_waf · src_ip)
-- [운영 주의] 현재 시드는 G-10 일일 기동으로 매일 재생성되는 ALB DNS를 고려해 서울 리전 ALB 패턴을
--   기본 허용한다. 실제 운영/고정 ALB DNS 또는 별도 커스텀 도메인이 확정되면 detect.detect_rules의
--   R-020(및 R-022 Origin) 허용 호스트 정규식을 해당 도메인으로 좁혀 갱신해야 한다.
INSERT INTO detect.detect_rules (
  id, name, engine, source_types, condition, on_missing, priority, group_by, description
) VALUES (
  'R-020',
  '비정상 Host 접근',
  'simple',
  ARRAY['aws_waf'],
  $json${"all": [
    {"field": "http_headers", "op": "regex", "value": "(?im)^host:\\s*\\S"},
    {"field": "http_headers", "op": "not_regex", "value": "(?im)^host:\\s*(juice-shop|localhost|127\\.0\\.0\\.1|[a-z0-9-]+\\.ap-northeast-2\\.elb\\.amazonaws\\.com)(:\\d+)?$"}
  ]}$json$::jsonb,
  'skip',
  'P3',
  'src_ip',
  'AWS WAF 웹 요청 Host 헤더가 허용 도메인(ALB·로컬 테스트) 외의 비정상 값인 경우 탐지'
)
ON CONFLICT (id) DO NOTHING;
