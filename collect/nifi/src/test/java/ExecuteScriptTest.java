import groovy.json.JsonSlurper;

import org.apache.nifi.processors.script.ExecuteScript;
import org.apache.nifi.util.TestRunner;
import org.apache.nifi.util.TestRunners;
import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.HexFormat;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;

class ExecuteScriptTest {
    private static TestRunner createExecuteScriptRunner() throws IOException {
        // ExecuteScript라는 프로세서의 설정 가져오기
        Map<?, ?> properties = NormalizeTestSupport.getProcessorProperties("ExecuteScript");
        // test용 executescript 실행 환경 생성
        TestRunner runner = TestRunners.newTestRunner(ExecuteScript.class);
        // 실제 실행 엔진인 Groovy 설정
        runner.setProperty("Script Engine", (String) properties.get("Script Engine"));
        // 실제 작성한 Groovy 코드 주입
        runner.setProperty("Script Body", (String) properties.get("Script Body"));

        runner.assertValid();

        return runner;
    }

    // CloudTrail 원본 한 건을 넣으면 event_id가 명세대로 SHA-256으로 계산되는지 확인
    @Test
    void eventIdMatchesSha256() throws Exception {

        // 실제 Groovy 코드가 설정된 테스트 실행 환경 생성
        TestRunner runner = createExecuteScriptRunner();

        // 마지막 줄의 역슬래시로 원본 끝에 줄바꿈이 붙지 않게 함
        String raw = """
                {"eventTime":"2026-12-17T00:00:00Z","eventName":"ListRoles"}\
                """;

        // Kafka의 logs.raw.trail 토픽에서 원본 한 건을 읽어 온 상황을 흉내냄
        runner.enqueue(
                raw.getBytes(StandardCharsets.UTF_8),
                Map.of("kafka.topic", "logs.raw.trail")
        );

        runner.run();    // ExecuteScript 실행

        // success 경로로 한 건이 넘어갔는지 확인
        runner.assertAllFlowFilesTransferred("success", 1);

        // 실제 Groovy 코드가 만든 event_id
        String actual = runner.getFlowFilesForRelationship("success")
                .get(0)
                .getAttribute("event_id");

        // 명세대로 로그 소스 + 줄바꿈 + 원본 바이트를 SHA-256으로 계산
        MessageDigest digest = MessageDigest.getInstance("SHA-256");

        String expected = HexFormat.of().formatHex(
                digest.digest(("cloudtrail\n" + raw).getBytes(StandardCharsets.UTF_8))
        );

        assertEquals(expected, actual);    // 직접 계산한 값과 실제 결과 비교
    }

    // 한글, 공백, 탭, 줄바꿈이 포함된 원본 로그가 raw 필드에 그대로 보존되는지 확인
    @Test
    void rawLogIsPreserved() throws Exception {

        TestRunner runner = createExecuteScriptRunner();

        // \t와 \s로 탭과 줄 끝의 공백을 원본에 포함
        String raw = """
                {
                \t"eventTime": "2026-12-17T00:00:00Z", "eventName": "ListRoles", "message": "한글 테스트"\s
                }\
                """;

        // Kafka에서 원본 로그 한 건을 읽어 온 상황을 흉내냄
        runner.enqueue(
                raw.getBytes(StandardCharsets.UTF_8),
                Map.of("kafka.topic", "logs.raw.trail")
        );

        runner.run();    // ExecuteScript 실행

        // success 경로로 한 건이 넘어갔는지 확인
        runner.assertAllFlowFilesTransferred("success", 1);

        // Groovy가 처리한 FlowFile의 본문을 문자열로 가져옴
        String content = runner.getFlowFilesForRelationship("success")
                .get(0)
                .getContent();

        // 처리 결과를 JSON으로 읽고 raw 필드 추출
        Map<?, ?> result = (Map<?, ?>) new JsonSlurper().parseText(content);
        String actual = (String) result.get("raw");

        assertEquals(raw, actual);    // 입력한 원본과 처리 후 원본이 동일한지 확인
    }

    // 잘못된 JSON이 들어오면 원본을 유지한 채 failure 경로로 넘어가는지 확인
    @Test
    void invalidJsonGoesToFailure() throws Exception {

        TestRunner runner = createExecuteScriptRunner();

        String raw = "not valid json";    // JSON 형식이 아닌 원본 로그

        // Kafka에서 잘못된 원본 로그 한 건을 읽어 온 상황을 흉내냄
        runner.enqueue(
                raw.getBytes(StandardCharsets.UTF_8),
                Map.of("kafka.topic", "logs.raw.trail")
        );

        runner.run();    // ExecuteScript 실행

        // failure 경로로 한 건이 넘어갔는지 확인
        runner.assertAllFlowFilesTransferred("failure", 1);

        // 실패한 FlowFile의 본문을 문자열로 가져옴
        String actual = runner.getFlowFilesForRelationship("failure")
                .get(0)
                .getContent();

        assertEquals(raw, actual);    // 실패한 원본이 그대로 유지되는지 확인
    }
}
