import groovy.json.JsonSlurper;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

final class LoadTestSupport {
    private static final Path FLOW_PATH = Path.of("flows/default/load.json");

    // 이름이 일치하는 프로세서의 설정을 반환
    static Map<String, String> getProcessorProperties(String name) throws IOException {
        return getProperties("processors", name);
    }

    // 이름이 일치하는 컨트롤러 서비스의 설정을 반환
    static Map<String, String> getServiceProperties(String name) throws IOException {
        return getProperties("controllerServices", name);
    }

    // kind: load.json에서 찾을 목록의 이름
    private static Map<String, String> getProperties(String kind, String name) throws IOException {
        String json = Files.readString(FLOW_PATH);
        Map<?, ?> root = (Map<?, ?>) new JsonSlurper().parseText(json);
        Map<?, ?> flowContents = (Map<?, ?>) root.get("flowContents");

        for (Object item : (List<?>) flowContents.get(kind)) {
            Map<?, ?> component = (Map<?, ?>) item;
            if (!name.equals(component.get("name"))) {
                continue;
            }

            Map<?, ?> saved = (Map<?, ?>) component.get("properties");
            Map<String, String> properties = new HashMap<>();
            saved.forEach((key, value) -> {
                // 값을 정하지 않은 설정은 null이므로 제외
                if (value != null) {
                    properties.put((String) key, (String) value);
                }
            });
            return properties;
        }

        throw new IllegalArgumentException(kind + "에서 찾을 수 없음: " + name);
    }
}
