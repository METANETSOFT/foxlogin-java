package app.foxlogin;

import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpHandler;
import com.sun.net.httpserver.HttpServer;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.function.Function;

/**
 * A tiny local {@code HttpServer} used by tests to mock Fox Login's HTTP API instead of mocking
 * {@code HttpClient} directly, mirroring the TS reference SDK's test {@code mockFetch} helper.
 */
final class TestHttpServer implements AutoCloseable {

    record RecordedCall(String path, String method, Map<String, List<String>> headers, String body, String query) {
    }

    record Response(int status, String body, Map<String, String> headers) {
        static Response json(int status, String body) {
            return new Response(status, body, Map.of());
        }
    }

    private final HttpServer server;
    private final List<RecordedCall> calls = new CopyOnWriteArrayList<>();
    private final AtomicInteger requestCount = new AtomicInteger();

    TestHttpServer(Map<String, Function<RecordedCall, Response>> routes) throws IOException {
        this.server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.createContext("/", exchange -> handle(exchange, routes));
        server.start();
    }

    private void handle(HttpExchange exchange, Map<String, Function<RecordedCall, Response>> routes) throws IOException {
        requestCount.incrementAndGet();
        String path = exchange.getRequestURI().getPath();
        String body = readBody(exchange.getRequestBody());
        RecordedCall call = new RecordedCall(path, exchange.getRequestMethod(), exchange.getRequestHeaders(), body,
                exchange.getRequestURI().getRawQuery());
        calls.add(call);

        Function<RecordedCall, Response> handler = routes.get(path);
        Response response = handler != null
                ? handler.apply(call)
                : Response.json(404, "{\"error\":{\"code\":\"not_found\",\"message\":\"nope\"}}");

        for (Map.Entry<String, String> h : response.headers().entrySet()) {
            exchange.getResponseHeaders().add(h.getKey(), h.getValue());
        }
        byte[] out = response.body() != null ? response.body().getBytes(StandardCharsets.UTF_8) : new byte[0];
        if (response.status() == 204 || out.length == 0) {
            exchange.sendResponseHeaders(response.status(), -1);
        } else {
            exchange.getResponseHeaders().add("Content-Type", "application/json");
            exchange.sendResponseHeaders(response.status(), out.length);
            exchange.getResponseBody().write(out);
        }
        exchange.getResponseBody().close();
    }

    private static String readBody(InputStream in) throws IOException {
        ByteArrayOutputStream buf = new ByteArrayOutputStream();
        in.transferTo(buf);
        return buf.toString(StandardCharsets.UTF_8);
    }

    String baseUrl() {
        return "http://127.0.0.1:" + server.getAddress().getPort();
    }

    /**
     * The calls made to the API, in order. Fetches of the discovery document
     * ({@code /.well-known/foxlogin-configuration}), which every client makes on first use since
     * SDK contract 0.11, are left out so call positions stay those of the API calls; count them
     * with {@link #countCallsTo(String)}.
     */
    List<RecordedCall> calls() {
        return calls.stream().filter(c -> !c.path().equals("/.well-known/foxlogin-configuration")).toList();
    }

    long countCallsTo(String path) {
        return calls.stream().filter(c -> c.path().equals(path)).count();
    }

    @Override
    public void close() {
        server.stop(0);
    }
}
