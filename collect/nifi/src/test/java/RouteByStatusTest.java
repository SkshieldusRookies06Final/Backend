import org.apache.nifi.processors.standard.RouteOnAttribute;
import org.apache.nifi.util.TestRunner;
import org.apache.nifi.util.TestRunners;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import java.util.Map;

// Route by status 프로세서: 저장하지 못한 이벤트를 상태 코드별로 나눔
// - rejected: 이벤트가 잘못돼 거부된 경우(400) -> DLQ로 전송
// - unmatched: 그 밖의 경우 -> 다시 저장 시도
class RouteByStatusTest {
    // 상태 코드가 들어 있는 이벤트 묶음을 프로세서에 전달하고 실행
    private TestRunner route(int status) throws Exception {
        TestRunner runner = TestRunners.newTestRunner(RouteOnAttribute.class);

        // load.json에 저장된 프로세서 설정을 runner에 적용
        LoadTestSupport.getProcessorProperties("Route by status")
                .forEach(runner::setProperty);

        // Elasticsearch의 오류 응답 중 상태 코드만 사용
        String error = "{\"status\":" + status + "}";

        // 속성만 확인하는 프로세서이므로 내용은 빈 배열로 둠
        runner.enqueue("[]", Map.of("elasticsearch.bulk.error", error));
        runner.run();
        return runner;
    }

    // 상태 코드가 400이면 DLQ로 이어지는 rejected로 보내는지 확인
    @Test
    void routesBadRequestToRejected() throws Exception {
        TestRunner runner = route(400);

        runner.assertAllFlowFilesTransferred("rejected", 1);
    }

    // 400이 아니면 다시 저장하도록 unmatched로 보내는지 확인
    @ParameterizedTest
    @ValueSource(ints = {403, 429, 500, 503})
    void routesOtherStatusToRetry(int status) throws Exception {
        TestRunner runner = route(status);

        runner.assertAllFlowFilesTransferred("unmatched", 1);
    }
}