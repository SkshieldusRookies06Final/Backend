import org.apache.nifi.util.MockFlowFile;
import org.apache.nifi.util.MockPropertyValue;
import org.junit.jupiter.api.Test;

import java.util.Map;

import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import static org.junit.jupiter.api.Assertions.assertEquals;

class KafkaMessageKeyTest {
    // src_ip 속성이 없으면 host가 Kafka 메시지 키로 선택되는지 확인
    @Test
    void usesHostWhenSourceIpIsMissing() throws Exception {
        // 실제 정규화 흐름에 저장된 Kafka Key 표현식을 읽음
        Map<?, ?> properties =
                NormalizeTestSupport.getProcessorProperties("PublishKafka");
        String expression = (String) properties.get("Kafka Key");

        // 출발지 없이 host만 추출된 FlowFile을 재현
        MockFlowFile flowFile = new MockFlowFile(1L);
        flowFile.putAttributes(Map.of("host", "iam.amazonaws.com"));

        String actual = new MockPropertyValue(expression)
                .evaluateAttributeExpressions(flowFile)
                .getValue();

        assertEquals("iam.amazonaws.com", actual);
    }

    // 출발지가 있으면 IP 주소와 서비스 이름 모두 그대로 키에 쓰는지 확인
    @ParameterizedTest
    // strings에 적힌 두 값으로 한 번에 하나씩 sourceIp에 넣어 총 메서드 두 번 실행
    @ValueSource(strings = {"192.0.2.10", "lambda.amazonaws.com"})
    void usesSourceIpWhenPresent(String sourceIp) throws Exception {
        Map<?, ?> properties =
                NormalizeTestSupport.getProcessorProperties("PublishKafka");
        String expression = (String) properties.get("Kafka Key");

        // 서로 다른 출발지와 host를 넣어 어느 속성이 선택되는지 확인
        MockFlowFile flowFile = new MockFlowFile(1L);
        flowFile.putAttributes(Map.of(
                "src_ip", sourceIp,
                "host", "iam.amazonaws.com"
        ));

        String actual = new MockPropertyValue(expression)
                .evaluateAttributeExpressions(flowFile)
                .getValue();

        assertEquals(sourceIp, actual);
    }

    // src_ip 속성이 빈 문자열이면 host가 Kafka 메시지 키로 선택되는지 확인
    @Test
    void usesHostWhenSourceIpIsEmpty() throws Exception {
        Map<?, ?> properties =
                NormalizeTestSupport.getProcessorProperties("PublishKafka");
        String expression = (String) properties.get("Kafka Key");

        // JSON의 src_ip가 null일 때 EvaluateJsonPath가 만드는 속성을 재현
        MockFlowFile flowFile = new MockFlowFile(1L);
        flowFile.putAttributes(Map.of(
                "src_ip", "",   // src_ip가 null
                "host", "iam.amazonaws.com"
        ));

        String actual = new MockPropertyValue(expression)
                .evaluateAttributeExpressions(flowFile)
                .getValue();

        assertEquals("iam.amazonaws.com", actual);  // host값이 kafka 메시지 키인지 확인
    }
}