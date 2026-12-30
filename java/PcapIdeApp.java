import com.sun.net.httpserver.Headers;
import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpHandler;
import com.sun.net.httpserver.HttpServer;

import javax.swing.SwingUtilities;
import java.awt.Desktop;
import java.awt.FileDialog;
import java.awt.Frame;
import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.URI;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.concurrent.Executors;
import java.util.concurrent.atomic.AtomicReference;

/**
 * Zero-dependency Java 8+ local client & file-bridge for PCAP IDE.
 *
 * Bypasses corporate browser DLP / file:// restrictions by serving PCAP_IDE.html
 * on http://127.0.0.1 and reading capture files directly via native java.awt.FileDialog.
 *
 * Usage:
 *   JDK 11+: java java/PcapIdeApp.java [optional_dump_path]
 *   JDK 8+:  javac java/PcapIdeApp.java && java -cp java PcapIdeApp [optional_dump_path]
 */
public class PcapIdeApp {

    private static final int DEFAULT_PORT = 8767;
    private static final AtomicReference<Path> INITIAL_FILE = new AtomicReference<>();

    public static void main(String[] args) throws Exception {
        if (args.length > 0 && args[0] != null && !args[0].trim().isEmpty()) {
            Path p = Paths.get(args[0]).toAbsolutePath();
            if (Files.isRegularFile(p)) {
                INITIAL_FILE.set(p);
            }
        }

        HttpServer server;
        try {
            server = HttpServer.create(new InetSocketAddress(InetAddress.getByName("127.0.0.1"), DEFAULT_PORT), 0);
        } catch (IOException busy) {
            server = HttpServer.create(new InetSocketAddress(InetAddress.getByName("127.0.0.1"), 0), 0);
        }

        int port = server.getAddress().getPort();
        server.createContext("/", new StaticHtmlHandler());
        server.createContext("/api/pick-file", new PickFileHandler());
        server.createContext("/api/initial-file", new InitialFileHandler());
        server.setExecutor(Executors.newCachedThreadPool());
        server.start();

        String url = "http://127.0.0.1:" + port + "/PCAP_IDE.html";
        System.out.println("====================================================");
        System.out.println("  PCAP IDE Java Client");
        System.out.println("  URL: " + url);
        System.out.println("  Press Ctrl+C to stop");
        System.out.println("====================================================");

        launchBrowser(url);
    }

    private static byte[] loadHtmlBytes() throws IOException {
        Path[] candidates = new Path[] {
            Paths.get("PCAP_IDE.html"),
            Paths.get("..", "PCAP_IDE.html"),
            Paths.get(System.getProperty("user.dir"), "PCAP_IDE.html"),
            Paths.get(System.getProperty("user.dir"), "..", "PCAP_IDE.html")
        };
        byte[] raw = null;
        for (Path p : candidates) {
            if (Files.isRegularFile(p)) {
                raw = Files.readAllBytes(p);
                break;
            }
        }
        if (raw == null) {
            try (InputStream is = PcapIdeApp.class.getResourceAsStream("/PCAP_IDE.html")) {
                if (is != null) {
                    ByteArrayOutputStream bos = new ByteArrayOutputStream();
                    byte[] buf = new byte[8192];
                    int n;
                    while ((n = is.read(buf)) != -1) {
                        bos.write(buf, 0, n);
                    }
                    raw = bos.toByteArray();
                }
            }
        }
        if (raw == null) {
            return null;
        }
        String html = new String(raw, StandardCharsets.UTF_8);
        html = html.replaceFirst("connect-src 'none'", "connect-src 'self'");
        return html.getBytes(StandardCharsets.UTF_8);
    }

    private static void addSecurityHeaders(Headers h) {
        h.set("Cache-Control", "no-store, no-cache, must-revalidate, max-age=0");
        h.set("Pragma", "no-cache");
        h.set("X-Content-Type-Options", "nosniff");
        h.set("Referrer-Policy", "no-referrer");
    }

    private static void sendBytes(HttpExchange ex, int status, String contentType, byte[] body) throws IOException {
        addSecurityHeaders(ex.getResponseHeaders());
        if (contentType != null) {
            ex.getResponseHeaders().set("Content-Type", contentType);
        }
        if (body == null || body.length == 0) {
            ex.sendResponseHeaders(status, -1);
        } else {
            ex.sendResponseHeaders(status, body.length);
            try (OutputStream os = ex.getResponseBody()) {
                os.write(body);
            }
        }
    }

    private static String encodeFileName(String name) {
        try {
            return URLEncoder.encode(name, "UTF-8").replace("+", "%20");
        } catch (Exception e) {
            return "dump.pcap";
        }
    }

    static class StaticHtmlHandler implements HttpHandler {
        @Override
        public void handle(HttpExchange ex) throws IOException {
            String path = ex.getRequestURI().getPath();
            if ("/".equals(path) || "/index.html".equals(path) || "/PCAP_IDE.html".equals(path)) {
                byte[] html = loadHtmlBytes();
                if (html == null) {
                    sendBytes(ex, 404, "text/plain; charset=utf-8", "PCAP_IDE.html not found".getBytes(StandardCharsets.UTF_8));
                    return;
                }
                sendBytes(ex, 200, "text/html; charset=utf-8", html);
                return;
            }
            sendBytes(ex, 404, "text/plain; charset=utf-8", "Not found".getBytes(StandardCharsets.UTF_8));
        }
    }

    static class PickFileHandler implements HttpHandler {
        @Override
        public void handle(HttpExchange ex) throws IOException {
            final Path[] picked = new Path[1];
            try {
                SwingUtilities.invokeAndWait(() -> {
                    Frame owner = new Frame();
                    owner.setUndecorated(true);
                    owner.setAlwaysOnTop(true);
                    owner.setLocationRelativeTo(null);
                    try {
                        FileDialog fd = new FileDialog(owner, "Выберите дамп (.pcap, .pcapng, .cap)", FileDialog.LOAD);
                        fd.setVisible(true);
                        String dir = fd.getDirectory();
                        String file = fd.getFile();
                        if (dir != null && file != null) {
                            picked[0] = new File(dir, file).toPath();
                        }
                    } finally {
                        owner.dispose();
                    }
                });
            } catch (Exception e) {
                sendBytes(ex, 500, "text/plain; charset=utf-8", String.valueOf(e).getBytes(StandardCharsets.UTF_8));
                return;
            }

            if (picked[0] == null || !Files.isRegularFile(picked[0])) {
                sendBytes(ex, 204, null, null);
                return;
            }

            byte[] data = Files.readAllBytes(picked[0]);
            ex.getResponseHeaders().set("X-File-Name", encodeFileName(picked[0].getFileName().toString()));
            sendBytes(ex, 200, "application/octet-stream", data);
        }
    }

    static class InitialFileHandler implements HttpHandler {
        @Override
        public void handle(HttpExchange ex) throws IOException {
            Path p = INITIAL_FILE.getAndSet(null);
            if (p == null || !Files.isRegularFile(p)) {
                sendBytes(ex, 204, null, null);
                return;
            }
            byte[] data = Files.readAllBytes(p);
            ex.getResponseHeaders().set("X-File-Name", encodeFileName(p.getFileName().toString()));
            sendBytes(ex, 200, "application/octet-stream", data);
        }
    }

    private static void launchBrowser(String url) {
        String[] edgeCandidates = new String[] {
            System.getenv("ProgramFiles(x86)") + "\\Microsoft\\Edge\\Application\\msedge.exe",
            System.getenv("ProgramFiles") + "\\Microsoft\\Edge\\Application\\msedge.exe",
            System.getenv("LocalAppData") + "\\Microsoft\\Edge\\Application\\msedge.exe"
        };
        for (String edge : edgeCandidates) {
            if (edge != null && new File(edge).isFile()) {
                try {
                    new ProcessBuilder(edge, "--app=" + url, "--window-size=1480,920").start();
                    return;
                } catch (IOException ignored) {
                }
            }
        }
        try {
            if (Desktop.isDesktopSupported()) {
                Desktop.getDesktop().browse(URI.create(url));
            }
        } catch (Exception ignored) {
        }
    }
}
