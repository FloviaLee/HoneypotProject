import java.net.URI;
import java.net.URLEncoder;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.time.Duration;

public class AttackSimulator {

    private static final String URL =
            "http://127.0.0.1:8080/";

    private static final HttpClient client =
            HttpClient.newBuilder()
                    .connectTimeout(Duration.ofSeconds(3))
                    .followRedirects(HttpClient.Redirect.NEVER)
                    .build();

    private static int totalAttempts = 0;
    private static int deniedAttempts = 0;

    public static void main(String[] args) throws Exception {

        System.out.println("Starting attack simulation...");

        // Simulate a brute-force pattern
        System.out.println("\n--- Brute-Force Simulation ---");

        String[] passwords = {
            "demo001", "demo002", "demo003",
            "demo004", "demo005"
        };

        for (String password : passwords) {
            sendAttempt("admin", password);
        }

        // Simulate a dictionary attack pattern
        System.out.println("\n--- Dictionary Simulation ---");

        String[] dictionary = {
            "password", "welcome", "admin",
            "test", "example"
        };

        for (String password : dictionary) {
            sendAttempt("root", password);
        }

        // Simulate a password spraying pattern
        System.out.println("\n--- Password Spraying Simulation ---");

        String[] usernames = {
            "admin", "root", "guest",
            "user", "support"
        };

        for (String username : usernames) {
            sendAttempt(username, "sample123");
        }

        // Simulate repeated login attempts
        System.out.println("\n--- Repeated Login Simulation ---");

        for (int i = 0; i < 5; i++) {
            sendAttempt("admin", "demo123");
        }

        // Display simulation results
        System.out.println("\n--- Simulation Complete ---");
        System.out.println("Total attempts: " + totalAttempts);
        System.out.println("Denied attempts: " + deniedAttempts);
    }

    // Send a synthetic login attempt to the local honeypot
    private static void sendAttempt(
            String username, String password) throws Exception {

        String data = "username=" +
                URLEncoder.encode(username, StandardCharsets.UTF_8)
                + "&password=" +
                URLEncoder.encode(password, StandardCharsets.UTF_8);

        HttpRequest request = HttpRequest.newBuilder()
                .uri(URI.create(URL))
                .timeout(Duration.ofSeconds(3))
                .header("Content-Type",
                        "application/x-www-form-urlencoded")
                .POST(HttpRequest.BodyPublishers.ofString(data))
                .build();

        HttpResponse<String> response = client.send(
                request, HttpResponse.BodyHandlers.ofString());

        totalAttempts++;

        if (response.statusCode() == 401) {
            deniedAttempts++;
        }

        System.out.println("Attempt " + totalAttempts +
                ": " + username +
                " | Status: " + response.statusCode());

        Thread.sleep(300);
    }
}