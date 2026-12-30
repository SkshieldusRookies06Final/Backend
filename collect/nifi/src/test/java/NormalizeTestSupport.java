import groovy.json.JsonSlurper;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.Map;

final class NormalizeTestSupport {
    private static final Path FLOW_PATH = Path.of("flows/default/normalize.json");

    static Map<?, ?> getProcessorProperties(String name) throws IOException {
        String json = Files.readString(FLOW_PATH);  // 실제 흐름 파일 읽기
        // JSON을 Java에서 접근할 수 있는 객체로 변환
        Map<?, ?> root = (Map<?, ?>) new JsonSlurper().parseText(json);
        Map<?, ?> flowContents = (Map<?, ?>) root.get("flowContents");  // 실제 흐름 내용 접근
        List<?> processors = (List<?>) flowContents.get("processors");  // NiFi 프로세서 목록 가져오기

        // 이름이 일치하는 프로세서의 설정을 가져옴
        for (Object item : processors) {
            Map<?, ?> processor = (Map<?, ?>) item;
            if (name.equals(processor.get("name"))) {
                return (Map<?, ?>) processor.get("properties");
            }
        }

        throw new IllegalArgumentException("프로세서를 찾을 수 없음: " + name);
    }
}
