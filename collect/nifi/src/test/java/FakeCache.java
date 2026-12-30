import org.apache.nifi.controller.AbstractControllerService;
import org.apache.nifi.distributed.cache.client.Deserializer;
import org.apache.nifi.distributed.cache.client.DistributedMapCacheClient;
import org.apache.nifi.distributed.cache.client.Serializer;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.HashMap;
import java.util.Map;

// Redis 대신 메모리에 값을 보관하는 시험용 캐시
class FakeCache extends AbstractControllerService implements DistributedMapCacheClient {
    final Map<String, String> values = new HashMap<>();
    boolean down;    // true면 Redis가 꺼진 것처럼 오류를 냄
    
    // Enrich가 넘긴 변환 코드로 값을 글자로 변환
    private static <T> String toText(T value, Serializer<T> serializer) throws IOException {
        ByteArrayOutputStream output = new ByteArrayOutputStream();
        serializer.serialize(value, output);
        return output.toString(StandardCharsets.UTF_8);
    }

    @Override
    public <K, V> void put(
            K key, V value,
            Serializer<K> keySerializer,
            Serializer<V> valueSerializer) throws IOException {
        values.put(toText(key, keySerializer), toText(value, valueSerializer));
    }

    // 키가 없으면 변환 코드에 null을 넘김
    @Override
    public <K, V> V get(
            K key,
            Serializer<K> keySerializer,
            Deserializer<V> valueDeserializer) throws IOException {
        
        if (down) throw new IOException("Redis가 꺼짐");
        String value = values.get(toText(key, keySerializer));
        return valueDeserializer.deserialize(value == null ? null : value.getBytes(StandardCharsets.UTF_8));
    }

    // Enrich는 get과 put만 씀. 아래는 틀에 필요해서 적어 둔 것
    @Override
    public <K, V> V getAndPutIfAbsent(
            K key, V value, Serializer<K> k,
            Serializer<V> v, Deserializer<V> d) {
        throw new UnsupportedOperationException();
    }

    @Override
    public <K, V> boolean putIfAbsent(
            K key, V value, Serializer<K> k, Serializer<V> v) {
        throw new UnsupportedOperationException();
    }

    @Override
    public <K> boolean containsKey(K key, Serializer<K> k) {
        throw new UnsupportedOperationException();
    }

    @Override
    public <K> boolean remove(K key, Serializer<K> k) {
        throw new UnsupportedOperationException();
    }

    @Override
    public void close() {
    }
}
