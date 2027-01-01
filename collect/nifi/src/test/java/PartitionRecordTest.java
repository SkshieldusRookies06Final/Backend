import org.apache.nifi.json.JsonRecordSetWriter;
import org.apache.nifi.json.JsonTreeReader;
import org.apache.nifi.processors.standard.PartitionRecord;
import org.apache.nifi.util.MockFlowFile;
import org.apache.nifi.util.TestRunner;
import org.apache.nifi.util.TestRunners;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import java.util.List;
import java.util.TimeZone;

import static org.junit.jupiter.api.Assertions.assertEquals;

class PartitionRecordTest {
    // 기존 시간대 정의
    private final TimeZone originalTimeZone = TimeZone.getDefault();

    // test 종료마다 시험에서 바꾼 서버 시간대를 원래대로 되돌림
    @AfterEach
    void restoreTimeZone() {
        TimeZone.setDefault(originalTimeZone);
    }

    // 로그 묶음을 PartitionRecord에 넣고, 색인 날짜별로 나뉜 결과를 반환
    private List<MockFlowFile> partition(String input) throws Exception {
        // test용 PartitionRecord 프로세서 정의
        TestRunner runner = TestRunners.newTestRunner(PartitionRecord.class);

        // 프로세서가 쓰는 컨트롤러 서비스(읽기, 쓰기)를 시험 환경에 등록
        JsonTreeReader reader = new JsonTreeReader();
        JsonRecordSetWriter writer = new JsonRecordSetWriter();
        runner.addControllerService("reader", reader);
        runner.addControllerService("writer", writer);

        // load.json에 저장된 서비스 설정을 적용한 뒤 켬
        // JSON reader 설정을 runner에 등록
        LoadTestSupport.getServiceProperties("JSON reader")
                .forEach((key, value) -> runner.setProperty(reader, key, value));
        // JSON writer 설정을 runner에 등록
        LoadTestSupport.getServiceProperties("JSON writer")
                .forEach((key, value) -> runner.setProperty(writer, key, value));
        runner.enableControllerService(reader);
        runner.enableControllerService(writer);

        // load.json에 저장된 프로세서 설정을 runner에 적용
        LoadTestSupport.getProcessorProperties("PartitionRecord")
                .forEach(runner::setProperty);

        // load.json에 저장된 서비스 ID는 시험 환경에는 없으므로
        // 위의 addControllerService에서 등록한 이름으로 변경
        runner.setProperty("Record Reader", "reader");
        runner.setProperty("Record Writer", "writer");

        runner.enqueue(input);
        runner.run();

        runner.assertTransferCount("failure", 0);
        return runner.getFlowFilesForRelationship("success");
    }

    // 서버 시간대와 관계없이 로그 시각을 한국 날짜로 바꾸는지 확인
    @ParameterizedTest
    @ValueSource(strings = {"UTC", "Asia/Seoul"})   // 2가지 string에 대해 순차 실행
    void usesKoreanDate(String serverTimeZone) throws Exception {
        TimeZone.setDefault(TimeZone.getTimeZone(serverTimeZone));

        // 한국 시각으로 12월 4일 0시
        List<MockFlowFile> midnight = partition(
                "[{\"@timestamp\":\"2026-12-03T15:00:00Z\"}]");

        // 한국 시각으로 12월 3일 23시 59분 59.123초
        List<MockFlowFile> beforeMidnight = partition(
                "[{\"@timestamp\":\"2026-12-03T14:59:59.123Z\"}]");

        assertEquals("2026.12.04",midnight.get(0).getAttribute("event.date"));
        assertEquals("2026.12.03",beforeMidnight.get(0).getAttribute("event.date"));
    }

    // 시각이 잘못된 로그가 섞여도 정상 로그와 잘 분리되는지 확인
    @Test
    void separatesInvalidTimestamp() throws Exception {
        List<MockFlowFile> results = partition("""
                [
                  {"@timestamp": "2026-12-03T15:00:00Z"},
                  {"@timestamp": "abc"}
                ]
                """);
        assertEquals(2, results.size());

        // 정상 로그가 든 결과는 하나이고, 로그도 한 건만 들어 있음
        List<MockFlowFile> valid = results.stream()
                .filter(file -> "2026.12.04".equals(
                        file.getAttribute("event.date")))
                .toList();
        // 입력한 로그 중 첫 번째만 정상 시각이므로 1개여야 함
        assertEquals(1, valid.size());
        assertEquals("1", valid.get(0).getAttribute("record.count"));
    }
}
