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