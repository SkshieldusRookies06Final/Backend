import org.apache.nifi.processors.standard.EvaluateJsonPath;
import org.apache.nifi.util.TestRunner;
import org.apache.nifi.util.TestRunners;
import org.junit.jupiter.api.Test;

import java.nio.charset.StandardCharsets;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertNull;

class EvaluateJsonPathTest {

    // 정규화된 src_ip와 host가 FlowFile 속성에 들어가고 본문은 그대로인지 확인
    @Test
    void extractsSourceAndHostWithoutChangingContent() throws Exception {
        Map<?, ?> properties =
                NormalizeTestSupport.getProcessorProperties("EvaluateJsonPath");
        TestRunner runner = TestRunners.newTestRunner(EvaluateJsonPath.class);

        // JSON 경로와 추출 옵션을 실제 normalize.json에서 가져옴
        properties.forEach((name, value) ->
                runner.setProperty((String) name, (String) value));
        runner.assertValid();

        String input = """
                {
                    "src_ip": "192.0.2.10",
                    "host": "iam.amazonaws.com"
                }
                """;
        byte[] original = input.getBytes(StandardCharsets.UTF_8);
        runner.enqueue(original);
        runner.run();

        // matched로 넘어간 한 건의 속성과 본문 바이트를 확인
        runner.assertAllFlowFilesTransferred("matched", 1);
        var output = runner.getFlowFilesForRelationship("matched").get(0);
        output.assertAttributeEquals("src_ip", "192.0.2.10");
        output.assertAttributeEquals("host", "iam.amazonaws.com");
        output.assertContentEquals(original);
    }

    // src_ip가 없으면 해당 속성을 만들지 않고 host만 추출하는지 확인
    @Test
    void skipsMissingSourceIp() throws Exception {
        Map<?, ?> properties =
                NormalizeTestSupport.getProcessorProperties("EvaluateJsonPath");
        TestRunner runner = TestRunners.newTestRunner(EvaluateJsonPath.class);
        properties.forEach((name, value) ->
                runner.setProperty((String) name, (String) value));
        runner.assertValid();

        String input = """
                {
                    "host": "iam.amazonaws.com"
                }
                """;
        runner.enqueue(input.getBytes(StandardCharsets.UTF_8));
        runner.run();

        runner.assertAllFlowFilesTransferred("matched", 1);
        var output = runner.getFlowFilesForRelationship("matched").get(0);

        assertNull(output.getAttribute("src_ip"));    // 출발지 속성이 생성되지 않았는지 확인
        output.assertAttributeEquals("host", "iam.amazonaws.com");
    }

}
