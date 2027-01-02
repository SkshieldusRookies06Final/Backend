import org.apache.nifi.processors.standard.RouteOnAttribute;
import org.apache.nifi.util.TestRunner;
import org.apache.nifi.util.TestRunners;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import java.util.Map;

// RouteOnAttribute 프로세서: 로그 묶음의 속성을 보고 어디로 보낼지 나누는 프로세서

// FlowFile의 구성
// - 속성: event.date = 2026.12.04 (PartitionRecord가 넣은 색인 날짜)
// - 내용: [{"@timestamp": "...", ...}] (정규화된 로그 묶음)
class RouteOnAttributeTest {
    // 주어진 속성을 가진 로그 묶음을 RouteOnAttribute에 넣고 실행
    private TestRunner route(Map<String, String> attributes) throws Exception {
        TestRunner runner = TestRunners.newTestRunner(RouteOnAttribute.class);

        // load.json에 저장된 프로세서 설정을 runner에 적용
        LoadTestSupport.getProcessorProperties("RouteOnAttribute")
                .forEach(runner::setProperty);

        // 속성만 보고 보낼 곳을 정하므로 내용은 빈 배열로 둠
        runner.enqueue("[]", attributes);   // (내용, 속성)
        runner.run();
        return runner;
    }

    // 날짜 모양이 맞으면 Elasticsearch로 이어지는 valid.index로 보내는지 확인
    @Test
    void routesValidDate() throws Exception {
        TestRunner runner = route(Map.of("event.date", "2026.12.04"));
        // 날짜 모양이 맞으면 router의 valid.index로 이동
        // 안 맞으면 unmatched로 이동
        runner.assertAllFlowFilesTransferred("valid.index", 1);
    }

    // 날짜 모양이 아니면 valid.index로 보내지 않는지 확인
    @ParameterizedTest
    @ValueSource(strings = {"abc", "", "2026-12-04", "2026.12.04-old"})
    void rejectsInvalidDate(String eventDate) throws Exception {
        TestRunner runner = route(Map.of("event.date", eventDate));

        runner.assertAllFlowFilesTransferred("unmatched", 1);
    }

    // @timestamp가 없어 event.date 속성이 만들어지지 않은 경우도 확인
    @Test
    void rejectsMissingDate() throws Exception {
        TestRunner runner = route(Map.of());

        runner.assertAllFlowFilesTransferred("unmatched", 1);
    }
}
