package soc.gateway;

import java.io.IOException;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;

import com.sun.net.httpserver.Headers;
import com.sun.net.httpserver.HttpServer;

/** 게이트웨이 뒤의 서비스 자리에 세우는 시험용 서버. 마지막으로 받은 요청을 기억한다. */
class StubServer {

    private final HttpServer server;
    volatile String path;
    volatile Headers headers;

    StubServer(String body) {
        try {
            server = HttpServer.create(new InetSocketAddress(InetAddress.getLoopbackAddress(), 0), 0);
        } catch (IOException e) {
            throw new IllegalStateException(e);
        }
        server.createContext("/", exchange -> {
            path = exchange.getRequestURI().getPath();
            headers = exchange.getRequestHeaders();
            exchange.getRequestBody().readAllBytes();
            byte[] bytes = body.getBytes(StandardCharsets.UTF_8);
            exchange.sendResponseHeaders(200, bytes.length);
            exchange.getResponseBody().write(bytes);
            exchange.close();
        });
        server.start();
    }

    String uri() {
        return "http://localhost:" + server.getAddress().getPort();
    }

    void clear() {
        path = null;
        headers = null;
    }
}
