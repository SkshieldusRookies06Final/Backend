import groovy.json.JsonOutput;
import groovy.json.JsonSlurper;

import org.apache.nifi.controller.ControllerService;
import org.apache.nifi.processors.groovyx.ExecuteGroovyScript;
import org.apache.nifi.util.TestRunner;
import org.apache.nifi.util.TestRunners;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;

// 정규화 이벤트에 자산 · 국가 · 차단 IP 표시가 붙는지 확인
class EnrichTest {
    private final FakeDatabase db = new FakeDatabase();
    private final FakeCache assetCache = new FakeCache();
    private final FakeCache blockCache = new FakeCache();
    private TestRunner runner;

    // 가짜 서비스를 켜고 CTL.이름 속성에 연결
    private void addService(String name, ControllerService service) throws Exception {
        runner.addControllerService(name, service); // blocklist cache 같은 기능 생성
        runner.enableControllerService(service);    // enable 활성화
        runner.setProperty("CTL." + name, name);    // CTL 속성 추가
    }

    // 시험마다 빈 캐시와 새 실행 환경에서 시작
    @BeforeEach
    void setUp() throws Exception {
        runner = TestRunners.newTestRunner(ExecuteGroovyScript.class);

        // 실제 흐름 파일에 있는 Enrich 코드를 넣음
        Map<?, ?> properties = NormalizeTestSupport.getProcessorProperties("Enrich");
        runner.setProperty("Script Body", (String) properties.get("Script Body"));

        // Enrich가 쓰는 서비스 네 개를 가짜로 연결
        addService("db", db);
        addService("assetCache", assetCache);
        addService("geoCache", new FakeCache());
        addService("blockCache", blockCache);

        // 가짜 DB에 시험용 값을 넣음
        db.addRow("enrich.assets", "iam.amazonaws.com",
                Map.of("asset_name", "IAM", "asset_criticality", "high"));
        db.addRow("enrich.geoip", "8.8.8.8",
                Map.of("country_code", "US"));
        db.addRow("alert.blocked_ips", "8.8.8.8",
                Map.of("ip", "8.8.8.8"));
        db.addRow("alert.blocked_ips", "2001:db8::1",
                Map.of("ip", "2001:db8::1"));
    }

    // 이벤트 한 건을 Enrich에 넣고 결과를 돌려줌
    private Map<?, ?> enrich(String source, String action, String srcIp, List<String> labels) {
        // 시험에 필요한 필드만 있는 로그 생성
        Map<String, Object> event = new HashMap<>();
        event.put("source_type", source);
        event.put("action", action);
        event.put("host", "iam.amazonaws.com");
        event.put("src_ip", srcIp);
        event.put("rule_labels", labels);

        runner.clearTransferState();    // 앞에서 나온 결과 미리 비워놓기
        runner.enqueue(JsonOutput.toJson(event));
        runner.run();
        runner.assertAllFlowFilesTransferred("success", 1);

        // 나온 결과를 JSON으로 읽음
        String content = runner.getFlowFilesForRelationship("success")
                .get(0)
                .getContent();
        return (Map<?, ?>) new JsonSlurper().parseText(content);
    }

    // 자산의 이름 · 중요도와 출발지 국가가 붙는지 확인
    @Test
    void addsAssetAndCountry() {
        Map<?, ?> event = enrich("cloudtrail", "allow", "8.8.8.8", null);

        assertEquals("IAM", event.get("asset_name"));
        assertEquals("high", event.get("asset_criticality"));
        assertEquals("US", event.get("src_country"));
    }

    // 같은 값을 다시 찾을 때 DB 대신 캐시를 쓰는지 확인(찾지 못한 국가도 포함)
    @Test
    void usesCacheOnSecondLookup() {
        enrich("cloudtrail", "allow", "10.0.0.5", null);
        Map<?, ?> event = enrich("cloudtrail", "allow", "10.0.0.5", null);

        // 캐시에서 꺼낸 값도 처음과 같아야 함
        assertEquals("IAM", event.get("asset_name"));
        assertNull(event.get("src_country"));

        // 두 번 넣었지만 DB 조회는 한 번씩만 남음
        assertEquals(List.of(
                "enrich.assets iam.amazonaws.com",
                "enrich.geoip 10.0.0.5"), db.queries);
    }

    // 출발지가 IP가 아니면 국가를 찾지 않는지 확인
    @Test
    void skipsCountryForNonIpSource() {
        Map<?, ?> event = enrich("cloudtrail", "allow", "ec2.amazonaws.com", null);

        assertNull(event.get("src_country"));

        // 자산만 찾고 국가는 DB에서 찾지 않음
        assertEquals(List.of("enrich.assets iam.amazonaws.com"), db.queries);
    }

    // AWS WAF에 의해 막힌 요청의 출발지가 차단 IP면 표시를 더하는지 확인
    @Test
    void addsBlocklistLabel() {
        // AWS WAF가 SQL 인젝션 요청에 붙이는 표시
        String sqli = "awswaf:managed:aws:sql-database:SQLi";

        // SQL 인젝션 표시가 이미 리스트에 있는 경우 리스트에 추가
        Map<?, ?> labeled = enrich(
                "aws_waf", "deny", "8.8.8.8", List.of(sqli));
        assertEquals(List.of(sqli, "soc:blocklist"),
                labeled.get("rule_labels"));

        // 표시된 리스트가 없는 경우 -> 리스트를 새로 만들고 차단 IP 표시만 추가
        Map<?, ?> unlabeled = enrich("aws_waf", "deny", "8.8.8.8", null);
        assertEquals(List.of("soc:blocklist"),
                unlabeled.get("rule_labels"));

        // 출발지가 IPv6이여도 똑같이 표시를 추가 
        Map<?, ?> ipv6 = enrich("aws_waf", "deny", "2001:db8::1", null);
        assertEquals(List.of("soc:blocklist"), ipv6.get("rule_labels"));
    }

    // 조건이 하나라도 맞지 않으면 표시를 붙이지 않는지 확인
    @Test
    void skipsBlocklistLabel() {
        // 출발지가 차단 목록에 없음
        Map<?, ?> notListed = enrich("aws_waf", "deny", "10.0.0.5", null);
        assertNull(notListed.get("rule_labels"));

        // 차단 IP지만 AWS WAF가 막지 않고 허용한 요청
        Map<?, ?> allowed = enrich("aws_waf", "allow", "8.8.8.8", null);
        assertNull(allowed.get("rule_labels"));

        // 차단 IP지만 AWS WAF가 아니라 CloudTrail 로그
        Map<?, ?> cloudtrail = enrich("cloudtrail", "deny", "8.8.8.8", null);
        assertNull(cloudtrail.get("rule_labels"));

        // 차단 목록에서 찾아본 IP는 첫 번째 경우의 10.0.0.5뿐
        assertEquals(Set.of("enrich:block:10.0.0.5"), blockCache.values.keySet());
    }

    // PostgreSQL이 꺼지면 값을 비우고, 다시 켜지면 붙이는지 확인
    @Test
    void leavesFieldsBlankWhileDatabaseIsDown() {
        // AWS WAF가 이미 붙여 둔 표시
        String sqli = "awswaf:managed:aws:sql-database:SQLi";

        // 꺼져 있을 때: 세 필드는 비고, 원래 표시만 남음
        db.down = true;
        Map<?, ?> failed = enrich("aws_waf", "deny", "8.8.8.8", List.of(sqli));
        assertNull(failed.get("asset_name"));
        assertNull(failed.get("asset_criticality"));
        assertNull(failed.get("src_country"));
        assertEquals(List.of(sqli), failed.get("rule_labels"));

        // 다시 켜졌을 때: 세 필드와 차단 IP 표시가 모두 붙음
        db.down = false;
        Map<?, ?> recovered = enrich("aws_waf", "deny", "8.8.8.8", List.of(sqli));
        assertEquals("IAM", recovered.get("asset_name"));
        assertEquals("high", recovered.get("asset_criticality"));
        assertEquals("US", recovered.get("src_country"));
        assertEquals(List.of(sqli, "soc:blocklist"), recovered.get("rule_labels"));
    }

    // 캐시(Redis)가 꺼지면 DB에서 찾지 않고 바로 값을 비우는지 확인
    @Test
    void skipsDatabaseWhileCacheIsDown() {
        assetCache.down = true;
        Map<?, ?> event = enrich("cloudtrail", "allow", "ec2.amazonaws.com", null);

        assertNull(event.get("asset_name"));
        assertNull(event.get("asset_criticality"));

        // DB를 조회한 기록이 하나도 없음
        assertEquals(List.of(), db.queries);
    }
}