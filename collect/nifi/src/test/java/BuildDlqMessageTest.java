import groovy.json.JsonSlurper;

import org.apache.nifi.processors.script.ExecuteScript;
import org.apache.nifi.util.MockFlowFile;
import org.apache.nifi.util.TestRunner;
import org.apache.nifi.util.TestRunners;
import org.junit.jupiter.api.Test;

import java.nio.charset.StandardCharsets;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;

// 정규화에 실패한 로그가 DLQ 메시지로 바뀌는지 확인
class BuildDlqMessageTest {

    // 실패한 로그 한 건을 넣고 만들어진 DLQ 메시지를 돌려줌
    private static MockFlowFile buildMessage(String body, Map<String, String> attributes) throws Exception {
        // 실제 흐름 파일에서 Build DLQ message의 설정을 가져옴
        Map<?, ?> properties = NormalizeTestSupport.getProcessorProperties("Build DLQ message");
        
        // 테스트용 ExecuteScript 실행 환경 생성
        TestRunner runner = TestRunners.newTestRunner(ExecuteScript.class);
        
        // 실행 엔진(Groovy)과 실제 작성한 코드를 넣음
        runner.setProperty("Script Engine", (String) properties.get("Script Engine"));
        runner.setProperty("Script Body", (String) properties.get("Script Body"));
        
        // 앞 단계에서 실패한 로그 한 건이 넘어온 상황 흉내
        runner.enqueue(body.getBytes(StandardCharsets.UTF_8), attributes);
        runner.run();   // Build DLQ message 실행
        
        // success 경로로 한 건이 넘어갔는지 확인
        runner.assertAllFlowFilesTransferred("success", 1);

        // 본문과 속성을 시험에서 확인할 수 있게 FlowFile 통째로 리턴
        return runner.getFlowFilesForRelationship("success").get(0);
    }

    // 깨진 JSON이 PARSE_ERROR와 함께 원본 그대로 담기는지 확인
    @Test
    void brokenJsonKeepsOriginal() throws Exception {
        // 닫는 중괄호가 없어 JSON으로 읽을 수 없는 원본
        // 따옴표, 역슬래시, 탭, 한글, 줄바꿈이 바뀌지 않아야 함
        String raw = "{\"eventName\": \"C:\\temp\"\t한글\n";

        // event_id가 없으면 첫 ExecuteScript에서 실패한 로그
        MockFlowFile output = buildMessage(raw, Map.of(
                "kafka.topic", "logs.raw.trail"
        ));

        // 메시지 전체를 비교해 필드가 세 개뿐인지도 함께 확인
        assertEquals(
                Map.of("stage", "normalize",       // 실패한 단계
                        "reason", "PARSE_ERROR",   // 읽지 못함
                        "original", raw),          // 넣은 원본 그대로
                new JsonSlurper().parseText(output.getContent()));
    }

    // 첫 단계를 통과한 뒤 실패하면 원본을 raw에서 꺼내는지 확인
    @Test
    void laterFailureUsesRawField() throws Exception {
        // 첫 ExecuteScript를 통과해 본문이 바뀐 로그
        // 받은 원본은 raw 필드에 문자열로 들어 있음
        String body = """
                {"event_id":"test-id","raw":"{\\"eventName\\":\\"ListRoles\\"}"}
                """;

        // event_id가 있으면 첫 ExecuteScript를 통과한 로그
        MockFlowFile output = buildMessage(body, Map.of(
                "kafka.topic", "logs.raw.trail",
                "event_id", "test-id"
        ));

        // 본문 전체가 아니라 raw 값만 original에 들어가야 함
        // 앞 단계가 적은 사유가 없으므로 INVALID_VALUE가 됨
        assertEquals(
                Map.of("stage", "normalize",
                        "reason", "INVALID_VALUE",
                        "original", "{\"eventName\":\"ListRoles\"}"),
                new JsonSlurper().parseText(output.getContent()));
    }

    // 앞 단계가 적어 둔 사유를 바꾸지 않는지 확인
    @Test
    void existingReasonIsKept() throws Exception {
        String body = """
                {"event_id":"test-id","raw":"original log"}
                """;

        // 앞 단계가 필수값이 없다고 사유를 적어 둔 상황을 흉내
        MockFlowFile output = buildMessage(body, Map.of(
                "kafka.topic", "logs.raw.trail",
                "event_id", "test-id",
                "normalize.failure.reason", "MISSING_REQUIRED"
        ));

        // DLQ 메시지에서 사유만 꺼내 비교
        Map<?, ?> message =
                (Map<?, ?>) new JsonSlurper().parseText(output.getContent());
        assertEquals("MISSING_REQUIRED", message.get("reason"));
    }

    // 메시지 키로 쓸 로그 소스가 읽은 토픽에 맞게 정해지는지 확인
    @ParameterizedTest
    // 한 줄이 시험 한 번을 의미
    // 쉼표 앞은 topic, 뒤는 sourceType
    @CsvSource({
            "logs.raw.trail, cloudtrail",
            "logs.raw.waf, aws_waf"
    })
    void sourceTypeFollowsTopic(String topic, String sourceType) throws Exception {
        // 본문은 같고 읽은 토픽만 다름
        MockFlowFile output = buildMessage("not json", Map.of(
                "kafka.topic", topic
        ));

        // Publish DLQ가 이 속성을 Kafka 메시지 키로 씀
        output.assertAttributeEquals("source_type", sourceType);
    }
}
