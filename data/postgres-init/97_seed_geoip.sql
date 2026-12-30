-- GeoIP 테이블의 초기 데이터 (G04c-T-001)
-- GeoIP 테이블에 초기 데이터를 삽입하는 SQL

-- IP Geolocation by DB-IP (https://db-ip.com)
-- 라이선스: CC BY 4.0
-- https://creativecommons.org/licenses/by/4.0/
-- 데이터의 판과 바꾼 내용은 geoip/README.md 참고

-- 이 파일이 오류가 나도 DB가 중단되지 않음
\set ON_ERROR_STOP off

-- geoip_empty 변수 생성 및 초기화
-- 처음 값은 false로 초기화
\set geoip_empty false

-- GeoIP 테이블이 비어 있는지 확인하고, 그 결과를 gset으로 geoip_empty 변수에 저장
SELECT NOT EXISTS (SELECT 1 FROM enrich.geoip) AS geoip_empty \gset 

\if :geoip_empty
BEGIN;  -- 트랜잭션 시작

-- CSV 파일을 읽어 geoip 테이블에 바로 넣음
-- HEADER true: 첫 번째 줄은 컬럼 이름이므로 건너뛰기
COPY enrich.geoip (network, country_code)
FROM '/docker-entrypoint-initdb.d/geoip/dbip-country-ipv4.csv'
WITH (FORMAT csv, HEADER true, ENCODING 'UTF8');

COMMIT;  -- 트랜잭션 커밋
\endif