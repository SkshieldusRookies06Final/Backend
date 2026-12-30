import groovy.json.JsonSlurper;

import org.apache.nifi.processors.jolt.JoltTransformJSON;
import org.apache.nifi.processors.script.ExecuteScript;
import org.apache.nifi.processors.standard.EvaluateJsonPath;
import org.apache.nifi.util.MockFlowFile;
import org.apache.nifi.util.TestRunner;
import org.apache.nifi.util.TestRunners;
import org.junit.jupiter.api.Test;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

class AwsWafNormalizeTest {
    private static String loadSchemaJson() throws Exception {
        String json = Files.readString(Path.of("flows/default/normalize.json"), StandardCharsets.UTF_8);
        Map<?, ?> root = (Map<?, ?>) new JsonSlurper().parseText(json);
        Map<?, ?> contexts = (Map<?, ?>) root.get("parameterContexts");
        Map<?, ?> collect = (Map<?, ?>) contexts.get("collect");
        List<?> params = (List<?>) collect.get("parameters");
        for (Object item : params) {
            Map<?, ?> p = (Map<?, ?>) item;
            if ("EVENT_SCHEMA_JSON".equals(p.get("name"))) {
                return (String) p.get("value");
            }
        }
        throw new IllegalStateException("EVENT_SCHEMA_JSON not found");
    }

    private static TestRunner buildExecuteScript(String name) throws Exception {
        Map<?, ?> props = NormalizeTestSupport.getProcessorProperties(name);
        TestRunner runner = TestRunners.newTestRunner(ExecuteScript.class);
        runner.setProperty("Script Engine", (String) props.get("Script Engine"));
        runner.setProperty("Script Body", (String) props.get("Script Body"));
        if ("Set ingested_at".equals(name)) {
            runner.setProperty("eventSchemaJson", loadSchemaJson());
        }
        runner.assertValid();
        return runner;
    }

    private static TestRunner buildJolt() throws Exception {
        Map<?, ?> props = NormalizeTestSupport.getProcessorProperties("JoltTransformJSON");
        TestRunner runner = TestRunners.newTestRunner(JoltTransformJSON.class);
        runner.setProperty("Jolt Transform", (String) props.get("Jolt Transform"));
        runner.setProperty("Jolt Specification", (String) props.get("Jolt Specification"));
        runner.assertValid();
        return runner;
    }

    private static TestRunner buildEvalJsonPath() throws Exception {
        Map<?, ?> props = NormalizeTestSupport.getProcessorProperties("EvaluateJsonPath");
        TestRunner runner = TestRunners.newTestRunner(EvaluateJsonPath.class);
        for (Map.Entry<?, ?> e : props.entrySet()) {
            if (e.getValue() != null) {
                runner.setProperty((String) e.getKey(), (String) e.getValue());
            }
        }
        runner.assertValid();
        return runner;
    }

    @Test
    void all100AwsWafSamplesMatchExpected26Fields() throws Exception {
        assertSamplesMatchExpected("waf_samples_100.jsonl", "waf_normalized_expected_100.ndjson", 100);
    }

    // 실제 로그에만 있던 구조(labels 키 없음, 그룹 안의 BLOCK, 규칙 상세, oversizeFields)를 본뜬 가짜 값 견본
    @Test
    void realShapeAwsWafSamplesMatchExpected26Fields() throws Exception {
        assertSamplesMatchExpected("waf_samples_real_shape.jsonl", "waf_normalized_expected_real_shape.ndjson", 4);
    }

    private static void assertSamplesMatchExpected(String samples, String expectedFile, int count) throws Exception {
        TestRunner execRunner = buildExecuteScript("ExecuteScript");
        TestRunner joltRunner = buildJolt();
        TestRunner evalRunner = buildEvalJsonPath();
        TestRunner ingestRunner = buildExecuteScript("Set ingested_at");

        List<String> rawLines = Files.readAllLines(Path.of("src/test/resources", samples), StandardCharsets.UTF_8)
                .stream().filter(l -> !l.isBlank()).toList();
        List<String> expLines = Files.readAllLines(Path.of("src/test/resources", expectedFile), StandardCharsets.UTF_8)
                .stream().filter(l -> !l.isBlank()).toList();

        assertEquals(count, rawLines.size());
        assertEquals(count, expLines.size());

        for (int i = 0; i < rawLines.size(); i++) {
            execRunner.enqueue(
                    rawLines.get(i).getBytes(StandardCharsets.UTF_8),
                    Map.of("kafka.topic", "logs.raw.waf", "test.row", String.valueOf(i))
            );
        }
        execRunner.run(count);
        List<MockFlowFile> execFail = execRunner.getFlowFilesForRelationship("failure");
        assertEquals(0, execFail.size(), () -> "ExecuteScript failures: " + execFail.size()
                + " first=" + execFail.get(0).getAttribute("test.row")
                + " reason=" + execFail.get(0).getAttribute("normalize.failure.reason")
                + " field=" + execFail.get(0).getAttribute("normalize.failure.field"));
        List<MockFlowFile> afterExec = execRunner.getFlowFilesForRelationship("success");
        assertEquals(count, afterExec.size());

        for (MockFlowFile ff : afterExec) joltRunner.enqueue(ff.toByteArray(), ff.getAttributes());
        joltRunner.run(count);
        List<MockFlowFile> afterJolt = joltRunner.getFlowFilesForRelationship("success");
        assertEquals(count, afterJolt.size());

        for (MockFlowFile ff : afterJolt) evalRunner.enqueue(ff.toByteArray(), ff.getAttributes());
        evalRunner.run(count);
        List<MockFlowFile> afterEval = evalRunner.getFlowFilesForRelationship("matched");
        assertEquals(count, afterEval.size());

        for (MockFlowFile ff : afterEval) ingestRunner.enqueue(ff.toByteArray(), ff.getAttributes());
        ingestRunner.run(count);
        List<MockFlowFile> failFiles = ingestRunner.getFlowFilesForRelationship("failure");
        assertEquals(0, failFiles.size(), () -> "Set ingested_at failures: " + failFiles.size()
                + " first=" + failFiles.get(0).getAttribute("test.row")
                + " reason=" + failFiles.get(0).getAttribute("normalize.failure.reason")
                + " field=" + failFiles.get(0).getAttribute("normalize.failure.field"));
        List<MockFlowFile> afterIngest = ingestRunner.getFlowFilesForRelationship("success");
        assertEquals(count, afterIngest.size());

        JsonSlurper slurper = new JsonSlurper();
        for (MockFlowFile ff : afterIngest) {
            int i = Integer.parseInt(ff.getAttribute("test.row"));
            @SuppressWarnings("unchecked")
            Map<String, Object> actual = new HashMap<>((Map<String, Object>) slurper.parseText(ff.getContent()));
            @SuppressWarnings("unchecked")
            Map<String, Object> expected = new HashMap<>((Map<String, Object>) slurper.parseText(expLines.get(i)));

            assertNotNull(actual.get("ingested_at"), "Row " + i + " missing ingested_at");
            assertTrue(actual.get("ingested_at").toString().endsWith("Z"), "Row " + i + " ingested_at not UTC Z");
            actual.remove("ingested_at");
            expected.remove("ingested_at");

            assertEquals(expected, actual, "Row " + i + " mismatch");
        }
    }

    @Test
    void all4DlqSamplesRouteToFailureWithExactReason() throws Exception {
        TestRunner execRunner = buildExecuteScript("ExecuteScript");
        List<String> dlqLines = Files.readAllLines(Path.of("src/test/resources/waf_dlq_samples.jsonl"), StandardCharsets.UTF_8)
                .stream().filter(l -> !l.isBlank()).toList();
        assertEquals(4, dlqLines.size());

        List<String> expectedReasons = List.of("PARSE_ERROR", "MISSING_REQUIRED", "MISSING_REQUIRED", "MISSING_REQUIRED");
        for (int i = 0; i < dlqLines.size(); i++) {
            execRunner.enqueue(
                    dlqLines.get(i).getBytes(StandardCharsets.UTF_8),
                    Map.of("kafka.topic", "logs.raw.waf", "test.row", String.valueOf(i))
            );
        }
        execRunner.run(4);
        List<MockFlowFile> failedList = execRunner.getFlowFilesForRelationship("failure");
        assertEquals(4, failedList.size());
        for (MockFlowFile failed : failedList) {
            int i = Integer.parseInt(failed.getAttribute("test.row"));
            assertEquals(expectedReasons.get(i), failed.getAttribute("normalize.failure.reason"), "DLQ row " + i);
        }
    }
}
