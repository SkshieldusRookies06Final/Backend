import groovy.json.JsonOutput;
import groovy.json.JsonSlurper;

import org.apache.nifi.processors.script.ExecuteScript;
import org.apache.nifi.util.MockFlowFile;
import org.apache.nifi.util.TestRunner;
import org.apache.nifi.util.TestRunners;
import org.junit.jupiter.api.Test;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

// Juice Shop 접속 로그(logs.raw.juice)가 이벤트 스키마대로 정규화되는지 확인 (G24-T-002)
class WebNormalizeTest {
    private static final String PATH = "/var/log/juice-shop/access.log.2026-12-30";

    private static String line(String ip, String request, String status) {
        return ip + " - - [30/Dec/2026:01:02:03 +0000] \"" + request + " HTTP/1.1\" " + status + " 26 \"-\" \"Mozilla/5.0 (한글)\"";
    }

    private static Map<String, Object> record(Object offset, String log) {
        Map<String, Object> r = new LinkedHashMap<>();
        r.put("@timestamp", 1798600000.123);
        r.put("path", PATH);
        r.put("offset", offset);
        r.put("log", log);
        return r;
    }

    private static MockFlowFile run(String processor, byte[] body, Map<String, String> attributes, String relationship) throws Exception {
        Map<?, ?> properties = NormalizeTestSupport.getProcessorProperties(processor);
        TestRunner runner = TestRunners.newTestRunner(ExecuteScript.class);
        runner.setProperty("Script Engine", (String) properties.get("Script Engine"));
        runner.setProperty("Script Body", (String) properties.get("Script Body"));
        if ("Set ingested_at".equals(processor)) {
            runner.setProperty("eventSchemaJson", Files.readString(Path.of("../../seams/event-schema.json"), StandardCharsets.UTF_8));
        }
        runner.assertValid();
        runner.enqueue(body, attributes);
        runner.run();
        runner.assertAllFlowFilesTransferred(relationship, 1);
        return runner.getFlowFilesForRelationship(relationship).get(0);
    }

    private static MockFlowFile normalize(Object record, String relationship) throws Exception {
        String body = record instanceof String text ? text : JsonOutput.toJson(record);
        return run("Normalize web", body.getBytes(StandardCharsets.UTF_8), Map.of("kafka.topic", "logs.raw.juice"), relationship);
    }

    private static Map<?, ?> event(String log) throws Exception {
        return (Map<?, ?>) new JsonSlurper().parseText(normalize(record(0, log), "success").getContent());
    }

    private static Map<?, ?> flow() throws Exception {
        String json = Files.readString(Path.of("flows/default/normalize.json"), StandardCharsets.UTF_8);
        return (Map<?, ?>) ((Map<?, ?>) new JsonSlurper().parseText(json)).get("flowContents");
    }

    // 식별자는 web · 경로 · 오프셋 · 로그 줄로 계산하고, 읽은 시각이 달라도 같다
    @Test
    void eventIdUsesPathOffsetAndLine() throws Exception {
        String log = line("203.0.113.7", "GET /한글?q=1", "200");
        String expected = HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256")
                .digest(("web\n" + PATH + "\n98\n" + log).getBytes(StandardCharsets.UTF_8)));
        assertEquals(expected, normalize(record(98, log), "success").getAttribute("event_id"));

        Map<String, Object> again = record(98, log);
        again.put("@timestamp", 1798699999.5);
        assertEquals(expected, normalize(again, "success").getAttribute("event_id"));
        assertNotEquals(expected, normalize(record(196, log), "success").getAttribute("event_id"));
        assertEquals(expected.length(), normalize(record(3_000_000_000L, log), "success").getAttribute("event_id").length());
    }

    // 뒤 단계의 스키마 검사까지 지나 26개 필드가 되는지 확인
    @Test
    void passesSchemaCheck() throws Exception {
        String log = line("::ffff:203.0.113.7", "POST /rest/user/login", "401");
        MockFlowFile first = normalize(record(0, log), "success");
        MockFlowFile done = run("Set ingested_at", first.toByteArray(), first.getAttributes(), "success");
        Map<?, ?> event = (Map<?, ?>) new JsonSlurper().parseText(done.getContent());

        assertEquals(26, event.size());
        assertEquals("web", event.get("source_type"));
        assertEquals("juice-shop", event.get("host"));
        assertEquals("2026-12-30T01:02:03Z", event.get("@timestamp"));
        assertEquals(1, event.get("event_count"));
        assertEquals("failure", event.get("action"));
        assertEquals("203.0.113.7", event.get("src_ip"));
        assertEquals("POST /rest/user/login · 203.0.113.7 · juice-shop · failure", event.get("message"));
        assertEquals(log, event.get("raw"));
        assertNull(event.get("http_method"));
    }

    // 로그인 요청의 401과 200만 결과를 붙인다
    @Test
    void onlyLoginResultBecomesAction() throws Exception {
        assertEquals("failure", event(line("203.0.113.7", "POST /rest/user/login", "401")).get("action"));
        assertEquals("success", event(line("203.0.113.7", "POST /rest/user/login", "200")).get("action"));
        // Juice Shop은 아래 둘도 같은 로그인으로 받는다
        assertEquals("failure", event(line("203.0.113.7", "POST /REST/User/Login/?a=1", "401")).get("action"));

        for (String[] c : new String[][]{
                {"GET /rest/products", "401"}, {"GET /rest/user/login", "401"}, {"POST /rest/user/login2", "401"},
                {"POST /rest/user/login", "403"}, {"POST /rest/user/login", "500"}, {"POST /rest/user/login", "-"}}) {
            assertFalse(event(line("203.0.113.7", c[0], c[1])).containsKey("action"), c[0] + " " + c[1]);
        }
    }

    // 주소가 IP가 아니면 필드를 빼고, 로그인 실패는 그대로 남긴다
    @Test
    void sourceIsKeptOnlyWhenItIsAnIp() throws Exception {
        assertEquals("2001:db8::1", event(line("2001:db8::1", "GET /", "200")).get("src_ip"));
        for (String ip : List.of("-", "attacker", "999.1.1.1", "203.0.113.7:8080")) {
            Map<?, ?> event = event(line(ip, "POST /rest/user/login", "401"));
            assertFalse(event.containsKey("src_ip"), ip);
            assertEquals("failure", event.get("action"), ip);
        }
    }

    // 읽지 못하는 줄도 버리지 않고, 읽은 시각으로 남긴다
    @Test
    void unknownLineIsKept() throws Exception {
        for (String log : List.of("not an access log", line("203.0.113.7", "GET /", "200").replace("30/Dec", "31/Foo"))) {
            Map<?, ?> event = event(log);
            assertEquals(log, event.get("raw"));
            assertTrue(event.get("@timestamp").toString().startsWith("2026-12-30T03:06:40.123"), log);
            assertFalse(event.containsKey("action"));
        }
    }

    // 시각은 UTC로 바꾼다
    @Test
    void timeIsUtc() throws Exception {
        assertEquals("2026-12-29T16:02:03Z",
                event(line("203.0.113.7", "GET /", "200").replace("+0000", "+0900")).get("@timestamp"));
    }

    // 실패하면 사유와 받은 그대로의 원본이 DLQ 메시지로 간다
    @Test
    void failureGoesToDlqWithReason() throws Exception {
        Map<Object, String> cases = new LinkedHashMap<>();
        cases.put("not json", "PARSE_ERROR");
        cases.put("[1]", "PARSE_ERROR");
        cases.put("", "PARSE_ERROR");
        cases.put(record(null, "x"), "MISSING_REQUIRED");
        cases.put(record(0, null), "MISSING_REQUIRED");
        cases.put(record("0", "x"), "INVALID_VALUE");
        cases.put(record(-1, "x"), "INVALID_VALUE");
        for (Map.Entry<Object, String> c : cases.entrySet()) {
            MockFlowFile failed = normalize(c.getKey(), "failure");
            MockFlowFile dlq = run("Build DLQ message", failed.toByteArray(), failed.getAttributes(), "success");
            assertEquals("web", dlq.getAttribute("source_type"));
            assertEquals(Map.of("stage", "normalize", "reason", c.getValue(), "original", failed.getContent()),
                    new JsonSlurper().parseText(dlq.getContent()));
        }
    }

    // logs.raw.juice를 읽는 곳이 하나뿐이고, 공통 단계와 DLQ로 이어지는지 확인
    @Test
    void flowIsWired() throws Exception {
        long readers = ((List<?>) flow().get("processors")).stream()
                .map(p -> ((Map<?, ?>) ((Map<?, ?>) p).get("properties")).get("Topics"))
                .filter(t -> t != null && t.toString().contains("logs.raw.juice")).count();
        assertEquals(1, readers);
        assertEquals("logs.raw.juice", NormalizeTestSupport.getProcessorProperties("ConsumeKafka juice").get("Topics"));

        List<String> wires = ((List<?>) flow().get("connections")).stream().map(c -> (Map<?, ?>) c)
                .map(c -> ((Map<?, ?>) c.get("source")).get("name") + ">" + c.get("selectedRelationships") + ">"
                        + ((Map<?, ?>) c.get("destination")).get("name")).toList();
        assertTrue(wires.containsAll(List.of(
                "ConsumeKafka juice>[success]>Normalize web",
                "Normalize web>[success]>EvaluateJsonPath",
                "Normalize web>[failure]>Build DLQ message")), wires.toString());
    }
}
