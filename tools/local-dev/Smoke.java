import com.faze.burp.api.Credentials;
import com.faze.burp.api.FazeApiClient;
import com.faze.burp.auth.LoginBackoff;
import com.faze.burp.auth.SessionManager;
import com.faze.burp.capture.CaptureRecord;
import com.faze.burp.capture.MemoryBudget;
import com.faze.burp.sync.BatchUploader;
import com.faze.burp.sync.CaptureQueue;
import com.faze.burp.sync.RetryPolicy;
import com.faze.burp.sync.TokenBucket;
import com.faze.burp.sync.TrafficLog;

import java.nio.charset.StandardCharsets;
import java.time.Clock;
import java.time.Instant;
import java.util.UUID;

/**
 * Headless end-to-end check of the built JAR against tools/local-dev/local_faze.py.
 * Usage: java -cp build/libs/faze-burp-extension-1.0.1.jar tools/local-dev/Smoke.java URL API_KEY CLIENT_TOKEN ART_UUID
 */
public class Smoke {
    public static void main(String[] a) throws Exception {
        java.net.URI base = FazeApiClient.validateBaseUrl(a[0]);
        if (base == null || !(base.getHost().equals("127.0.0.1") || base.getHost().equals("localhost"))) {
            System.err.println("Smoke only talks to a local FAZE (127.0.0.1 / localhost); refusing " + a[0]);
            System.exit(2);
        }
        SessionManager sessions = new SessionManager(new LoginBackoff(Clock.systemUTC()));
        SessionManager.Status s = sessions.login(new FazeApiClient(base,
                Credentials.of(a[1].toCharArray(), a[2], a[3])));
        System.out.println("login: " + s.state() + " - " + s.message());
        if (s.state() != SessionManager.State.CONNECTED) {
            System.exit(1);
        }
        long gen = sessions.generation();
        CaptureQueue queue = new CaptureQueue(new MemoryBudget(MemoryBudget.DEFAULT_LIMIT));
        TrafficLog log = new TrafficLog();
        String[] urls = {
                "http://127.0.0.1:8081/api/users?id=1&token=REDACTED&page=2",
                "http://localhost:8082/api/users",
                "http://localhost:8081/logout",
                "http://127.0.0.5:8081/api/users",
        };
        for (String url : urls) {
            System.out.printf("  client: %-60s %s%n", url, sessions.scope().decide(url).reason());
            queue.offer(rec(url, gen));
        }
        queue.offer(new CaptureRecord(UUID.randomUUID().toString(), "PROXY", "WEBSOCKET", "http://localhost:8083/socket?token=REDACTED", 0,
                ("WEBSOCKET /socket?token=REDACTED HTTP/1.1\r\nHost: localhost:8083\r\n"
                        + "X-Faze-Ws-Direction: client_to_server\r\nX-Faze-Ws-Frame: text\r\n\r\n{\"op\":\"sub\"}")
                        .getBytes(StandardCharsets.ISO_8859_1),
                new byte[0], false, false, Instant.now(), 0, "", gen));
        queue.offer(rec("http://127.0.0.1:8081/api/orders/7", gen - 1));

        BatchUploader uploader = new BatchUploader(queue, sessions, log, new RetryPolicy(() -> 0.5),
                new TokenBucket(1.0, 2, System.nanoTime()), Thread::sleep);
        Thread t = new Thread(uploader, "faze-uploader");
        t.start();
        for (int i = 0; i < 50 && log.accepted() + log.rejected() < urls.length + 1; i++) {
            Thread.sleep(100);
        }
        uploader.stop();
        t.interrupt();
        t.join(2000);
        for (TrafficLog.Entry e : log.snapshot()) {
            System.out.printf("  %-9s %-4s %-55s %s%n", e.outcome(), e.method(), e.url(), e.detail());
        }
        System.out.println("accepted=" + log.accepted() + " rejected=" + log.rejected() + " left in queue=" + queue.size());
        sessions.logout("done");
    }

    static CaptureRecord rec(String url, long gen) {
        String path = url.replaceFirst("^https?://[^/]+", "");
        byte[] req = ("GET " + path + " HTTP/1.1\r\nHost: 127.0.0.1:8081\r\nCookie: session=SHOULD-NOT-BE-STORED\r\n"
                + "X-Api-Key: SHOULD-NOT-BE-STORED\r\n\r\n").getBytes(StandardCharsets.ISO_8859_1);
        byte[] resp = "HTTP/1.1 200 OK\r\nSet-Cookie: session=SHOULD-NOT-BE-STORED\r\nContent-Type: application/json\r\n\r\n{\"ok\":true}"
                .getBytes(StandardCharsets.ISO_8859_1);
        // Same client-side redaction as the real extension; the server strips again.
        byte[] cleanReq = com.faze.burp.privacy.RedactionPolicy.apply(req).bytes();
        byte[] cleanResp = com.faze.burp.privacy.RedactionPolicy.apply(resp).bytes();
        return new CaptureRecord(UUID.randomUUID().toString(), "PROXY", "GET", url, 200, cleanReq, cleanResp,
                false, false, Instant.now(), 0, "", gen);
    }
}
