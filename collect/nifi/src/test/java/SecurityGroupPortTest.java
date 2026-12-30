import groovy.json.JsonSlurper;

import org.apache.nifi.processors.jolt.JoltTransformJSON;
import org.apache.nifi.processors.script.ExecuteScript;
import org.apache.nifi.util.TestRunner;
import org.apache.nifi.util.TestRunners;
import org.junit.jupiter.api.Test;

import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;

// 보안 그룹에 인바운드를 더한 기록의 포트가 dst_port로 옮겨지는지 확인
class SecurityGroupPortTest {
    // 기대값으로 쓸 포트 범위 하나를 만듦
    private static Map<String, Integer> range(int first, int last) {
        return Map.of("gte", first, "lte", last);
    }

    // 원본 한 건을 ExecuteScript와 Jolt에 차례로 넣고 dst_port를 꺼냄
    private static Object extractPorts(String eventName, String requestParameters) throws Exception {
        String raw = """
                {"eventTime":"2026-12-17T00:00:00Z","eventName":"%s","requestParameters":%s}
                """.formatted(eventName, requestParameters); 

        // 1단계: 실제 흐름 파일의 Groovy 코드로 포트를 꺼냄
        Map<?, ?> script = NormalizeTestSupport.getProcessorProperties("ExecuteScript");
        TestRunner scriptRunner = TestRunners.newTestRunner(ExecuteScript.class);
        scriptRunner.setProperty("Script Engine", (String) script.get("Script Engine"));
        scriptRunner.setProperty("Script Body", (String) script.get("Script Body"));
        scriptRunner.enqueue(raw.getBytes(StandardCharsets.UTF_8), Map.of("kafka.topic", "logs.raw.trail"));
        scriptRunner.run();

        scriptRunner.assertAllFlowFilesTransferred("success", 1);
        
        // 2단계: 1단계의 결과를 실제 흐름 파일의 Jolt 규칙에 넣음
        Map<?, ?> jolt = NormalizeTestSupport.getProcessorProperties("JoltTransformJSON");
        TestRunner joltRunner = TestRunners.newTestRunner(JoltTransformJSON.class);
        joltRunner.setProperty("Jolt Transform", (String) jolt.get("Jolt Transform"));
        joltRunner.setProperty("Jolt Specification", (String) jolt.get("Jolt Specification"));
        joltRunner.enqueue(scriptRunner.getFlowFilesForRelationship("success").get(0).getContent());
        joltRunner.run();

        joltRunner.assertAllFlowFilesTransferred("success", 1);

        // 변환이 끝난 JSON에서 dst_port만 돌려줌. 값이 없으면 null
        String content = joltRunner.getFlowFilesForRelationship("success").get(0).getContent();
        return ((Map<?, ?>) new JsonSlurper().parseText(content)).get("dst_port");
    }

    // 여러 규칙의 포트가 원본 순서대로 한 번씩만 들어가는지 확인
    @Test
    void portsKeepOrderWithoutDuplicates() throws Exception {

        // 443이 22보다 먼저 나와야 함 -> 크기순으로 정렬하지 않음
        // 마지막 udp 443은 앞의 tcp 443과 범위가 같아 한 번만 남음
        assertEquals(List.of(range(443, 443), range(22, 22)), extractPorts("AuthorizeSecurityGroupIngress", """
                {"ipPermissions":{"items":[
                    {"ipProtocol":"tcp","fromPort":443,"toPort":443},
                    {"ipProtocol":"tcp","fromPort":22,"toPort":22},
                    {"ipProtocol":"udp","fromPort":443,"toPort":443}]}}"""));
    }

    // items가 없는 옛 호출 방식의 포트를 읽는지 확인
    @Test
    void oldRequestFormatIsRead() throws Exception {
        // ipPermissions가 비어 있고 포트가 requestParameters 바로 아래에 있음
        assertEquals(List.of(range(22, 22)), extractPorts("AuthorizeSecurityGroupIngress", """
                {"ipPermissions":{},"ipProtocol":"tcp","fromPort":22,"toPort":22}"""));
    }

    // 범위로 열면 시작과 끝 포트가 모두 들어가는지 확인
    @Test
    void rangeKeepsBothEnds() throws Exception {
        // fromPort 20은 gte에, toPort 25는 lte에 들어가야 함
        assertEquals(List.of(range(20, 25)), extractPorts("AuthorizeSecurityGroupIngress", """
                {"ipPermissions":{"items":[{"ipProtocol":"tcp","fromPort":20,"toPort":25}]}}"""));
    }

    // 모든 프로토콜을 열면 전체 포트 범위가 들어가는지 확인
    @Test
    void allProtocolsOpenEveryPort() throws Exception {
        // -1은 원본에 포트가 없어도 모든 포트를 연 것임
        assertEquals(List.of(range(0, 65535)), extractPorts("AuthorizeSecurityGroupIngress", """
                {"ipPermissions":{"items":[{"ipProtocol":"-1"}]}}"""));
    }

    // 넣을 포트가 없으면 null인지 확인
    @Test
    void rulesWithoutValidPortsBecomeNull() throws Exception {
        // ICMP의 fromPort 8은 포트가 아니라 ICMP 유형 번호임
        // 70000은 포트 번호로 쓸 수 없는 값임
        assertNull(extractPorts("AuthorizeSecurityGroupIngress", """
                {"ipPermissions":{"items":[
                    {"ipProtocol":"icmp","fromPort":8,"toPort":0},
                    {"ipProtocol":"tcp"},
                    {"ipProtocol":"tcp","fromPort":70000,"toPort":70000}]}}"""));
    }

    // 보안 그룹 규칙을 지우는 기록에서는 포트를 넣지 않는지 확인
    @Test
    void otherEventHasNoPorts() throws Exception {
        // 요청 값의 모양은 같고 이벤트 이름만 다름
        assertNull(extractPorts("RevokeSecurityGroupIngress", """
                {"ipPermissions":{"items":[{"ipProtocol":"tcp","fromPort":22,"toPort":22}]}}"""));
    }
}
