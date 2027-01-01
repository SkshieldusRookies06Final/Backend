# GeoIP 데이터

`dbip-country-ipv4.csv`는 IP 대역과 국가 코드 데이터이다.
`97_seed_geoip.sql`이 읽어 `enrich.geoip` 테이블에 넣는다.

## 출처

- [IP Geolocation by DB-IP](https://db-ip.com)
- 데이터: [IP to Country Lite](https://db-ip.com/db/download/ip-to-country-lite), 2026년 12월 판
- 라이선스: [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/)
- DB-IP 데이터의 일부는 [GeoNames](https://www.geonames.org)에서 온다.

## 원본에서 바꾼 것

- 시작 IP와 끝 IP로 된 범위를 CIDR로 변환
- IPv6 대역 제외
- 국가를 알 수 없는 대역(`ZZ`) 제외
- 첫 줄에 열 이름(`network,country_code`) 추가

## 데이터가 들어갔는지 확인

CSV를 읽지 못해도 DB는 정상적으로 시작된다.
이때 `enrich.geoip` 테이블은 비어 있고, 이벤트의 `src_country`가 모두 null이 된다.
DB를 새로 만든 뒤에는 행 수를 확인한다.

```sql
SELECT count(*) FROM enrich.geoip;
```

`602571`이 나오면 모두 들어간 것이다.
`0`이면 CSV 파일이 있는지 확인하고 `97_seed_geoip.sql`을 다시 실행한다.

로컬 컴포즈에서는 저장소 맨 위에서 아래 명령으로 확인한다.

```bash
docker compose -f infra/docker-compose.yml --env-file .env \
  exec postgres psql -U zerolog -c "SELECT count(*) FROM enrich.geoip;"
```