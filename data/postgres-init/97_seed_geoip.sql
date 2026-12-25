-- GeoIP 테이블의 초기 데이터 (G04c-T-001)
-- GeoIP 테이블에 초기 데이터를 삽입하는 SQL

-- 이 파일이 오류가 나도 DB가 중단되지 않음
\set ON_ERROR_STOP off

-- geoip_empty 변수 생성 및 초기화
-- 처음 값은 false로 초기화
\set geoip_empty false

-- GeoIP 테이블이 비어 있는지 확인하고, 그 결과를 gset으로 geoip_empty 변수에 저장
SELECT NOT EXISTS (SELECT 1 FROM enrich.geoip) AS geoip_empty \gset 

\if :geoip_empty
BEGIN;  -- 트랜잭션 시작

-- IP 대역 CSV를 담을 임시 테이블(열 순서는 CSV 파일과 동일)
CREATE TEMP TABLE seed_blocks (
    network cidr,   -- IP 대역
    geoname_id text,    -- IP를 실제로 쓰는 곳으로 추정되는 국가의 번호
    registered_country_geoname_id text, -- IP 대역을 받은 자가 등록한 국가의 번호
    represented_country_geoname_id text, -- IP를 쓰는 자가 소속된 국가의 번호
    is_anonymous_proxy text,    -- 익명 프록시 여부(0 또는 1)
    is_satellite_provider text  -- 위성 인터넷 여부(0 또는 1)
) ON COMMIT DROP;

-- 국가 CSV를 담을 임시 테이블(열 순서는 CSV 파일과 동일)
CREATE TEMP TABLE seed_countries (
    geoname_id text PRIMARY KEY,    -- 국가의 번호, seed_blocks 테이블의 geoname_id와 연결
    locale_code text,   -- 이름에 쓴 언어 코드
    continent_code text,    -- 대륙 코드
    continent_name text,    -- 대륙 이름
    country_iso_code text,  -- 국가 코드 두 글자
    country_name text,  -- 국가 이름
    is_in_european_union text   -- 유럽연합 국가 여부(0 또는 1)
) ON COMMIT DROP;

-- CSV 파일을 읽어 임시 테이블에 넣음
COPY seed_blocks
FROM '/docker-entrypoint-initdb.d/geoip/GeoLite2-Country-Blocks-IPv4.csv'
WITH (FORMAT csv, HEADER true, ENCODING 'UTF8');    -- HEADER true: 첫 번째 줄은 컬럼 이름이므로 건너뛰기

COPY seed_countries
FROM '/docker-entrypoint-initdb.d/geoip/GeoLite2-Country-Locations-utf.csv'
WITH (FORMAT csv, HEADER true, ENCODING 'UTF8');

-- 국가 번호로 두 테이블을 JOIN하여 실제 geoip 테이블에 넣을 데이터를 준비
INSERT INTO enrich.geoip (network, country_code)
(
    SELECT b.network, coalesce(c.country_iso_code, r.country_iso_code)
    FROM seed_blocks b  -- seed_block에는 국가가 번호로만 존재
    LEFT JOIN seed_countries c ON c.geoname_id = b.geoname_id
    LEFT JOIN seed_countries r ON r.geoname_id = b.registered_country_geoname_id
    WHERE coalesce(c.country_iso_code, r.country_iso_code) IS NOT NULL
);

COMMIT;  -- 트랜잭션 커밋
\endif




