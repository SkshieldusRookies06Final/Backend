import groovy.json.JsonSlurper;

import org.apache.nifi.processors.jolt.JoltTransformJSON;
import org.apache.nifi.util.TestRunner;
import org.apache.nifi.util.TestRunners;
import org.junit.jupiter.api.Test;

import java.nio.charset.StandardCharsets;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;

class JoltTransformJsonTest {
    // 원본의 출발지와 서비스가 src_ip와 host로 옮겨지고 기존 필드가 유지되는지 확인
    @Test
    void cloudTrailFieldsAreMapped() throws Exception {

        // 실제 NiFi의 JoltTransformJSON 설정 가져오기
        Map<?, ?> properties = NormalizeTestSupport.getProcessorProperties("JoltTransformJSON");

        // 테스트용 JoltTransformJSON 실행 환경 생성
        TestRunner runner = TestRunners.newTestRunner(JoltTransformJSON.class);

        // 실제 정규화 흐름에서 사용하는 변환 방식과 필드 매핑 규칙 적용
        runner.setProperty("Jolt Transform",
                (String) properties.get("Jolt Transform"));
        runner.setProperty("Jolt Specification",
                (String) properties.get("Jolt Specification"));

        runner.assertValid();    // 프로세서 설정이 유효한지 확인

        // ExecuteScript가 처리한 결과를 흉내냄
        String input = """
                {
                    "event_id": "test-id",
                    "source_type": "cloudtrail",
                    "raw": "original log",
                    "record": {
                        "sourceIPAddress": "lambda.amazonaws.com",
                        "eventSource": "iam.amazonaws.com"
                    }
                }
                """;

        runner.enqueue(input.getBytes(StandardCharsets.UTF_8));
        runner.run();    // JoltTransformJSON 실행

        // success 경로로 한 건이 넘어갔는지 확인
        runner.assertAllFlowFilesTransferred("success", 1);

        // 필드 매핑이 끝난 결과를 JSON으로 읽음
        String content = runner.getFlowFilesForRelationship("success")
                .get(0)
                .getContent();

        Map<?, ?> result = (Map<?, ?>) new JsonSlurper().parseText(content);

        // IP가 아닌 서비스 이름도 출발지에 그대로 들어가는지 확인
        assertEquals("lambda.amazonaws.com", result.get("src_ip"));
        assertEquals("iam.amazonaws.com", result.get("host"));

        // ExecuteScript에서 만든 기존 필드가 유지되는지 확인
        assertEquals("test-id", result.get("event_id"));
        assertEquals("cloudtrail", result.get("source_type"));
        assertEquals("original log", result.get("raw"));

        // 필드 매핑에 사용한 record가 최종 결과에서 제거됐는지 확인
        assertFalse(result.containsKey("record"));
    }
}
