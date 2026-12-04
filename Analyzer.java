import java.nio.file.*;
import java.io.*;
import java.util.*;

public class Analyzer {

    public static void main(String[] args) throws IOException {

        Path logFile = Path.of("attempts.csv");

        if (!Files.exists(logFile)) {
            System.out.println("No log file found.");
            return;
        }

        Map<String, Integer> usernames = new HashMap<>();
        Map<String, Integer> passwords = new HashMap<>();
        Map<String, Integer> ipAddresses = new HashMap<>();
        Map<String, Integer> attemptsByMinute = new TreeMap<>();

        int totalAttempts = 0;
        int deniedAttempts = 0;

        // Read the CSV file
        try (BufferedReader reader =
                     Files.newBufferedReader(logFile)) {

            // Skip the header
            reader.readLine();

            String line;

            while ((line = reader.readLine()) != null) {

                String[] data = line.split(",", -1);

                if (data.length != 5 ||
                        data[0].length() < 16) {
                    continue;
                }

                String timestamp = data[0];
                String ip = data[1];
                String username = data[2];
                String passwordHash = data[3];
                String status = data[4];

                totalAttempts++;

                if (status.equals("Denied")) {
                    deniedAttempts++;
                }

                // Count occurrences
                usernames.merge(username, 1, Integer::sum);
                passwords.merge(passwordHash, 1, Integer::sum);
                ipAddresses.merge(ip, 1, Integer::sum);

                // Group timestamps by minute
                String minute = timestamp.substring(0, 16);

                attemptsByMinute.merge(
                        minute, 1, Integer::sum);
            }
        }

        // Display general statistics
        System.out.println("\n==============================");
        System.out.println("    HONEYPOT ANALYSIS REPORT");
        System.out.println("==============================");

        System.out.println("Total login attempts: "
                + totalAttempts);

        System.out.println("Denied login attempts: "
                + deniedAttempts);

        System.out.println("Unique usernames: "
                + usernames.size());

        System.out.println("Unique passwords: "
                + passwords.size());

        System.out.println("Unique IP addresses: "
                + ipAddresses.size());

        if (totalAttempts > 0) {

            double denialRate =
                    100.0 * deniedAttempts / totalAttempts;

            System.out.printf(
                    "Denial rate: %.2f%%\n", denialRate);
        }

        // Display the top 10 usernames
        printTopTen("Top 10 Usernames", usernames, false);

        // Display the top 10 protected passwords
        printTopTen("Top 10 Password Hashes", passwords, true);

        // Display the most common IP addresses
        printTopTen("Top 10 IP Addresses", ipAddresses, false);

        // Display login attempts over time
        System.out.println("\n--- Attempts Per Minute (UTC) ---");

        for (Map.Entry<String, Integer> entry :
                attemptsByMinute.entrySet()) {

            System.out.println(entry.getKey() + " | " +
                    "#".repeat(Math.min(entry.getValue(), 40)) +
                    " (" + entry.getValue() + ")");
        }
    }

    // Sort and display the 10 most common values
    private static void printTopTen(
            String title, Map<String, Integer> data,
            boolean shortenHash) {

        System.out.println("\n--- " + title + " ---");

        List<Map.Entry<String, Integer>> entries =
                new ArrayList<>(data.entrySet());

        // Sort from highest to lowest frequency
        entries.sort((a, b) -> {
            int comparison = Integer.compare(
                    b.getValue(), a.getValue());

            if (comparison == 0) {
                return a.getKey().compareTo(b.getKey());
            }

            return comparison;
        });

        for (int i = 0; i < Math.min(10, entries.size()); i++) {

            Map.Entry<String, Integer> entry = entries.get(i);

            String name = entry.getKey();
            int count = entry.getValue();

            // Shorten hashes for readability
            if (shortenHash && name.length() > 12) {
                name = name.substring(0, 12) + "...";
            }

            System.out.printf("%-18s | %-40s (%d)%n",
                    name,
                    "#".repeat(Math.min(count, 40)),
                    count);
        }
    }
}