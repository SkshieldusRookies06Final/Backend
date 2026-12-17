package login.search.es;

import java.net.http.HttpClient;
import java.time.Duration;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.http.client.JdkClientHttpRequestFactory;
import org.springframework.web.client.RestClient;

/**
 * Elasticsearch(7.10.0-oss) 연결.
 *
 * <p>Spring의 RestClient로 JSON을 직접 보낸다. ES에는 인증이 없으므로 이 서비스는 조회만 한다(TH-12) —
 * 색인을 만들거나 문서를 쓰거나 지우는 호출을 두지 않는다.
 *
 * <p>준비 확인에 ES 연결을 넣지 않는다(G-08 "배포와 종료"). 그래서 ES 상태 검사(health indicator)를 만들지 않는다.
 * 요청 제한 시간은 G-08d(G08d-T-002)가 정한다. 여기서는 연결 제한 시간만 둔다.
 */
@Configuration
public class ElasticsearchConfig {

    @Bean
    RestClient elasticsearchClient(
            @Value("${search.elasticsearch.url}") String baseUrl,
            @Value("${search.elasticsearch.connect-timeout}") Duration connectTimeout) {
        HttpClient http = HttpClient.newBuilder()
                .connectTimeout(connectTimeout)
                .build();
        return RestClient.builder()
                .baseUrl(baseUrl)
                .requestFactory(new JdkClientHttpRequestFactory(http))
                .build();
    }
}
