import groovy.json.JsonSlurper;

import org.apache.nifi.controller.ControllerService;
import org.apache.nifi.processor.Processor;
import org.apache.nifi.processors.groovyx.ExecuteGroovyScript;
import org.apache.nifi.processors.jolt.JoltTransformJSON;
import org.apache.nifi.processors.script.ExecuteScript;
import org.apache.nifi.util.TestRunner;
import org.apache.nifi.util.TestRunners;
import org.junit.jupiter.api.Test;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;

// AWS WAF 원본 로그가 정규화를 거친 뒤에도 자산 · 국가가 붙는지 확인
class AwsWafEnrichTest {
    // 실제 흐름 파일의 설정 가운데 names에 적은 것만 그대로 넣음
    private static TestRunner processor(String name, Class<? extends Processor> type,
                                        String... names) throws Exception {
        Map<?, ?> properties = NormalizeTestSupport.getProcessorProperties(name);
        TestRunner runner = TestRunners.newTestRunner(type);
        for (String property : names) {
            runner.setProperty(property, (String) properties.get(property));
        }
        return runner;
    }

    private static void addService(TestRunner runner, String name, ControllerService service) throws Exception {
        runner.addControllerService(name, service);
        runner.enableControllerService(service);
        runner.setProperty("CTL." + name, name);
    }

    // 한 건을 넣고 success로 나온 내용을 돌려줌
    private static String run(TestRunner runner, String content) {
        runner.enqueue(content, Map.of("kafka.topic", "logs.raw.waf"));
        runner.run();
        runner.assertAllFlowFilesTransferred("success", 1);
        return runner.getFlowFilesForRelationship("success").get(0).getContent();
    }

    // 자산은 host(웹 ACL 이름)로, 국가는 출발지 IP로 찾아 붙임
    @Test
    void addsAssetAndCountryToWafEvent() throws Exception {
        // 웹 ACL은 Login-acl, 출발지는 198.51.100.1, WAF가 적은 국가는 KR인 견본
        String raw = Files.readAllLines(Path.of("src/test/resources/waf_samples_100.jsonl")).get(0);

        FakeDatabase db = new FakeDatabase();
        db.addRow("enrich.assets", "Login-acl",
                Map.of("asset_name", "Juice Shop", "asset_criticality", "high"));
        // KR과 다른 값을 넣어, 국가가 로그가 아니라 GeoIP 테이블에서 온 것인지 가름
        db.addRow("enrich.geoip", "198.51.100.1", Map.of("country_code", "US"));

        TestRunner enrich = processor("Enrich", ExecuteGroovyScript.class, "Script Body");
        addService(enrich, "db", db);
        addService(enrich, "assetCache", new FakeCache());
        addService(enrich, "geoCache", new FakeCache());
        addService(enrich, "blockCache", new FakeCache());

        String mapped = run(processor("ExecuteScript", ExecuteScript.class,
                "Script Engine", "Script Body"), raw);
        String normalized = run(processor("JoltTransformJSON", JoltTransformJSON.class,
                "Jolt Transform", "Jolt Specification"), mapped);
        Map<?, ?> event = (Map<?, ?>) new JsonSlurper().parseText(run(enrich, normalized));

        assertEquals("aws_waf", event.get("source_type"));
        assertEquals("Juice Shop", event.get("asset_name"));
        assertEquals("high", event.get("asset_criticality"));
        assertEquals("US", event.get("src_country"));
    }
}
