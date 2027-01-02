import groovy.json.JsonSlurper;

import org.apache.nifi.processors.script.ExecuteScript;
import org.apache.nifi.util.MockFlowFile;
import org.apache.nifi.util.TestRunner;
import org.apache.nifi.util.TestRunners;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.nio.charset.StandardCharsets;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

// load 흐름의 Build DLQ message 프로세서: 저장하지 못한 이벤트 한 건을 DLQ 메시지로 변환
class BuildLoadDlqMessageTest {
    private TestRunner runner;

    // 시험마다 load.json에 저장된 설정으로 프로세서를 새로 준비
    @BeforeEach
    void setUp() throws Exception {
        runner = TestRunners.newTestRunner(ExecuteScript.class);

        LoadTestSupport.getProcessorProperties("Build DLQ message")
                .forEach(runner::setProperty);
    }

    // 이벤트 한 건을 전달하고, 만들어진 DLQ 메시지를 반환
    private MockFlowFile build(String body, Map<String, String> attributes) {
        runner.enqueue(body.getBytes(StandardCharsets.UTF_8), attributes);
        runner.run();

        runner.assertAllFlowFilesTransferred("success", 1);
        return runner.getFlowFilesForRelationship("success").get(0);
    }

    // DLQ 메시지의 필드가 세 개뿐이고 original이 받은 내용과 같은지 확인
    private void assertMessage(String original, MockFlowFile output) {
        assertEquals(
                Map.of("stage", "index",
                        "reason", "INDEX_REJECTED",
                        "original", original),
                new JsonSlurper().parseText(output.getContent()));
    }

    // 거부된 이벤트여도 null 필드와 한글까지 그대로 남는지 확인
    @Test
    void rejectedEventKeepsOriginal() {
        String event = """
                {"event_id":"test-id","source_type":"aws_waf",\
                "user":null,"message":"한글"}""";

        MockFlowFile output = build(event, Map.of());
        assertMessage(event, output);
    }

    // 이벤트의 로그 소스를 메시지 키로 쓸 속성에 추가하는지 확인
    @Test
    void sourceTypeIsAddedAsAttribute() {
        String event = """
                {"event_id":"test-id","source_type":"aws_waf"}""";

        MockFlowFile output = build(event, Map.of());

        // Publish DLQ가 이 속성을 메시지 키로 사용함
        output.assertAttributeEquals("source_type", "aws_waf");
    }

    // 읽을 수 없는 메시지는 내용을 그대로 남기고 로그 소스 속성은 추가하지 않는지 확인
    @Test
    void unreadableMessageKeepsOriginal() {
        // 닫는 중괄호가 없어 JSON으로 읽을 수 없는 내용
        String broken = "{\"event_id\": \"C:\\temp\"\t한글\n";

        MockFlowFile output = build(broken, Map.of());

        assertMessage(broken, output);
        // source_type을 읽을 수 없으므로 메시지 키를 비워 둠
        output.assertAttributeNotExists("source_type");
    }

    // 로그에 오류 종류와 위치를 남기고, 필드 값은 남기지 않는지 확인
    @Test
    void logHasErrorInfoWithoutFieldValue() {
        String event = """
                {"event_id":"test-id","source_type":"cloudtrail",\
                "dst_ip":"secret-value"}""";
        // Elasticsearch의 오류 이유에는 필드 값(내용)이 들어 있음
        String error = """
                {"status":400,"error":{"type":"mapper_parsing_exception",\
                "reason":"failed to parse 'secret-value'"}}""";

        build(event, Map.of(
                "elasticsearch.bulk.error", error,
                "kafka.topic", "logs.normalized",
                "kafka.offset", "15"));

        // Error 로그가 한 건인지 확인한 뒤 내용을 확인
        var logs = runner.getLogger().getErrorMessages();
        assertEquals(1, logs.size());
        String log = logs.get(0).getMsg();

        // 원인을 찾는 데 필요한 값이 로그에 있는지 확인
        assertTrue(log.contains("type=mapper_parsing_exception"), log);
        assertTrue(log.contains("event_id=test-id"), log);
        assertTrue(log.contains("topic=logs.normalized"), log);
        assertTrue(log.contains("offset=15"), log);
        
        // 필드 값은 로그에 없는지 확인
        assertFalse(log.contains("secret-value"), log);
    }
}
