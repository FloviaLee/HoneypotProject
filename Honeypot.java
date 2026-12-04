import com.sun.net.httpserver.HttpServer;
import com.sun.net.httpserver.HttpExchange;
import java.net.InetSocketAddress;
import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.io.*;
import java.time.Instant;
import java.security.SecureRandom;
import java.util.*;
import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;

public class Honeypot {

    private static final Path LOG_FILE = Path.of("attempts.csv");
    private static final Path KEY_FILE = Path.of("secret.key");
    private static byte[] secretKey;

    public static void main(String[] args) throws Exception {

        // Restrict newly created files on Unix-based systems
        initializeFiles();

        // Create a server that only runs locally
        HttpServer server = HttpServer.create(
                new InetSocketAddress("127.0.0.1", 8080), 0);

        server.createContext("/", Honeypot::handleLogin);
        server.start();

        System.out.println("Honeypot is running!");
        System.out.println("Visit http://127.0.0.1:8080");
    }

    // Create the log file and secret key
    private static void initializeFiles() throws IOException {

        if (!Files.exists(KEY_FILE)) {
            secretKey = new byte[32];
            new SecureRandom().nextBytes(secretKey);

            Files.write(KEY_FILE, secretKey,
                    StandardOpenOption.CREATE_NEW);
        } else {
            secretKey = Files.readAllBytes(KEY_FILE);
        }

        if (!Files.exists(LOG_FILE)) {
            Files.writeString(LOG_FILE,
                    "Timestamp,IP,Username,PasswordHash,Status\n",
                    StandardOpenOption.CREATE_NEW);
        }

        // Restrict file access to the owner
        Files.setPosixFilePermissions(KEY_FILE,
                java.nio.file.attribute.PosixFilePermissions
                        .fromString("rw-------"));

        Files.setPosixFilePermissions(LOG_FILE,
                java.nio.file.attribute.PosixFilePermissions
                        .fromString("rw-------"));
    }

    // Handle requests to the login page
    private static void handleLogin(HttpExchange exchange)
            throws IOException {

        if (!exchange.getRequestURI().getPath().equals("/")) {
            sendResponse(exchange, 404, "Page not found");
            return;
        }

        if (exchange.getRequestMethod().equals("GET")) {

            // Display the login page
            String html = Files.readString(Path.of("login.html"));
            sendResponse(exchange, 200, html);

        } else if (exchange.getRequestMethod().equals("POST")) {

            // Limit the amount of incoming data
            byte[] body = exchange.getRequestBody()
                    .readNBytes(4097);

            if (body.length > 4096) {
                sendResponse(exchange, 413, "Request too large");
                return;
            }

            String formData = new String(
                    body, StandardCharsets.UTF_8);

            Map<String, String> form;

            try {
                form = parseForm(formData);
            } catch (IllegalArgumentException e) {
                sendResponse(exchange, 400, "Invalid request");
                return;
            }

            String username = form.getOrDefault("username", "");
            String password = form.getOrDefault("password", "");

            String ip = exchange.getRemoteAddress()
                    .getAddress().getHostAddress();

            if (username.length() > 100 ||
                    password.length() > 256) {
                sendResponse(exchange, 400, "Input too long");
                return;
            }

            // Record the attempted login
            try {
                logAttempt(username, password, ip);
            } catch (Exception e) {
                System.err.println("Unable to record attempt.");
                sendResponse(exchange, 500, "Server error");
                return;
            }

            // Always deny access
            sendResponse(exchange, 401,
                    "<h2>Invalid username or password.</h2>"
                    + "<a href='/'>Try again</a>");

        } else {
            sendResponse(exchange, 405, "Method not allowed");
        }
    }

    // Extract username and password from the HTML form
    private static Map<String, String> parseForm(String data) {

        Map<String, String> form = new HashMap<>();

        for (String pair : data.split("&")) {

            String[] parts = pair.split("=", 2);

            if (parts.length == 2) {
                String key = URLDecoder.decode(
                        parts[0], StandardCharsets.UTF_8);

                String value = URLDecoder.decode(
                        parts[1], StandardCharsets.UTF_8);

                form.put(key, value);
            }
        }

        return form;
    }

    // Protect passwords using HMAC-SHA-256
    private static String hashPassword(String password)
            throws Exception {

        Mac mac = Mac.getInstance("HmacSHA256");

        mac.init(new SecretKeySpec(secretKey, "HmacSHA256"));

        byte[] hash = mac.doFinal(
                password.getBytes(StandardCharsets.UTF_8));

        StringBuilder result = new StringBuilder();

        for (byte b : hash) {
            result.append(String.format("%02x", b));
        }

        return result.toString();
    }

    // Store login attempt information in the CSV file
    private static synchronized void logAttempt(
            String username, String password, String ip)
            throws Exception {

        String timestamp = Instant.now().toString();

        // Remove characters that could interfere with CSV formatting
        username = username.replaceAll("[^a-zA-Z0-9_.@-]", "_");

        // Prevent spreadsheet formula interpretation
        if (username.startsWith("@") ||
                username.startsWith("-")) {
            username = "_" + username;
        }

        String passwordHash = hashPassword(password);

        String record = timestamp + "," +
                ip + "," +
                username + "," +
                passwordHash + "," +
                "Denied\n";

        Files.writeString(LOG_FILE, record,
                StandardOpenOption.APPEND);

        System.out.println("Login attempt recorded: "
                + username + " | " + ip + " | " + timestamp);
    }

    // Send an HTTP response back to the client
    private static void sendResponse(
            HttpExchange exchange, int status, String response)
            throws IOException {

        byte[] bytes = response.getBytes(StandardCharsets.UTF_8);

        exchange.getResponseHeaders().set(
                "Content-Type", "text/html; charset=UTF-8");

        exchange.sendResponseHeaders(status, bytes.length);

        try (OutputStream output = exchange.getResponseBody()) {
            output.write(bytes);
        } finally {
            exchange.close();
        }
    }
}