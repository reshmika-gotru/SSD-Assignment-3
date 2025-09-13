import java.time.Instant;
import java.util.Map;
import java.util.Scanner;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;
import java.util.logging.Level;
import java.util.logging.Logger;
import java.util.regex.Pattern;

/**
 * SecureApp - Demonstration of Application-Layer protections (Layer 7)
 *
 * Run: javac SecureApp.java
 *      java SecureApp
 */
public class SecureApp {

    private static final Logger LOGGER = Logger.getLogger("SecureApp");
    private static final Pattern NAME_PATTERN = Pattern.compile("^[A-Za-z0-9 \\-_.]{1,100}$");
    private static final Map<String, TokenBucket> LIMITERS = new ConcurrentHashMap<>();
    private static final Map<String, String> USERS = new ConcurrentHashMap<>(); // username -> role
    private static final String ADMIN_ROLE = "ADMIN";
    //private static final String USER_ROLE = "USER";

    static {
        // Seed "users"
        USERS.put("Alice", "USER");
        USERS.put("Bob", "ADMIN");
    }

    @SuppressWarnings("ConvertToStringSwitch")
    public static void main(String[] args) {
    LOGGER.setLevel(Level.INFO);
    csrfToken = generateToken();
    LOGGER.log(Level.INFO, "CSRF token for session (client must supply this): {0}", csrfToken);
    System.out.println("CSRF token: " + csrfToken); // easy to copy

    String clientId = "client-127.0.0.1";
    System.out.println("=== SecureApp Layer-7 Demo ===");
    System.out.println("Commands: lookup, upload, auth, token, token new, exit");

    try (Scanner scanner = new Scanner(System.in)) {
        String authUser = null;
        while (true) {
            System.out.print("\nCommand> ");
            String cmd = scanner.nextLine().trim().toLowerCase();

            if (cmd.equals("exit")) break;
            else if (cmd.equals("lookup")) handleLookup(scanner, clientId, csrfToken, authUser);
            else if (cmd.equals("upload")) handleUpload(scanner, clientId, csrfToken, authUser);
            else if (cmd.equals("auth"))   authUser = handleAuth(scanner);
            else if (cmd.equals("token")) {
                System.out.println("Current CSRF token: " + csrfToken);
            } else if (cmd.equals("token new")) {
                csrfToken = generateToken();
                LOGGER.log(Level.INFO, "CSRF token regenerated: {0}", csrfToken);
                System.out.println("New CSRF token: " + csrfToken);
            } else {
                System.out.println("Unknown command. Use: lookup, upload, auth, token, token new, exit");
            }
        }
    }
}
    private static String csrfToken;

    // Generates a random CSRF token using UUID
    private static String generateToken() {
        return UUID.randomUUID().toString();
    }

    private static void handleLookup(Scanner scanner, String clientId, String csrfToken, String authUser) {
        if (!consumeToken(clientId)) {
            System.out.println("429 Too Many Requests - rate limited");
            LOGGER.log(Level.WARNING, "Rate limited request for client {0}", clientId);
            return;
        }

        System.out.print("Provide CSRF token: ");
        String providedCsrf = scanner.nextLine().trim();
        if (!checkCsrf(providedCsrf, csrfToken)) {
            System.out.println("403 Forbidden - CSRF validation failed");
            LOGGER.log(Level.WARNING, "CSRF check failed for client {0}", clientId);
            return;
        }

        System.out.print("Enter name to look up: ");
        String name = scanner.nextLine().trim();

        if (!validateName(name)) {
            System.out.println("400 Bad Request - invalid input");
            LOGGER.log(Level.WARNING, "Input validation failed for value: {0}", name);
            return;
        }

        boolean canSeeSensitive = hasRole(authUser, ADMIN_ROLE);

        if ("MY NAME IS UNKNOWN".equalsIgnoreCase(name)) {
            String email = "unknown@example.com";
            printSafeResponse(name, email, canSeeSensitive);
        } else if ("JOHN DOE".equalsIgnoreCase(name)) {
            String email = "john.doe@example.com";
            printSafeResponse(name, email, canSeeSensitive);
        } else {
            System.out.println("404 Not Found");
        }
    }

    private static void handleUpload(Scanner scanner, String clientId, String csrfToken, String authUser) {
        if (!consumeToken(clientId)) {
            System.out.println("429 Too Many Requests - rate limited");
            LOGGER.log(Level.WARNING, "Rate limited upload request for client {0}", clientId);
            return;
        }

        System.out.print("Provide CSRF token: ");
        String providedCsrf = scanner.nextLine().trim();
        if (!checkCsrf(providedCsrf, csrfToken)) {
            System.out.println("403 Forbidden - CSRF validation failed");
            LOGGER.warning("CSRF check failed on upload");
            return;
        }

        if (authUser == null) {
            System.out.println("401 Unauthorized - please 'auth' first");
            return;
        }

        System.out.print("Enter filename: ");
        String filename = scanner.nextLine().trim();

        System.out.print("Enter file size in bytes: ");
        String sizeStr = scanner.nextLine().trim();
        long size;
        try {
            size = Long.parseLong(sizeStr);
        } catch (NumberFormatException e) {
            System.out.println("400 Bad Request - invalid size");
            return;
        }

        if (!isSafeFilename(filename)) {
            System.out.println("400 Bad Request - unsafe filename");
            LOGGER.log(Level.WARNING, "Unsafe filename attempt: {0}", filename);
            return;
        }

        if (size > 5 * 1024 * 1024) { // 5 MB
            System.out.println("413 Payload Too Large");
            return;
        }

        System.out.println("File accepted. Saved as: /uploads/" + sanitizeFilename(filename));
    }

    private static String handleAuth(Scanner scanner) {
        System.out.print("Username: ");
        String user = scanner.nextLine().trim();
        if (USERS.containsKey(user)) {
            System.out.println("Authenticated as " + user + " (role=" + USERS.get(user) + ")");
            LOGGER.log(Level.INFO, "User {0} authenticated successfully", user);
            return user;
        } else {
            System.out.println("Authentication failed");
            LOGGER.log(Level.WARNING, "Failed authentication attempt for user {0}", user);
            return null;
        }
    }

    private static boolean validateName(String name) {
        return name != null && NAME_PATTERN.matcher(name).matches();
    }

    private static String escapeHtml(String s) {
        if (s == null) return null;
        return s.replace("&", "&amp;")
                .replace("<", "&lt;")
                .replace(">", "&gt;")
                .replace("\"", "&quot;")
                .replace("'", "&#39;");
    }

    private static void printSafeResponse(String name, String email, boolean showSensitive) {
        String safeName = escapeHtml(name);
        String safeEmail = escapeHtml(email);
        System.out.println("200 OK");
        System.out.println("Name : " + safeName);
        System.out.println("Email: " + safeEmail);
        if (showSensitive) {
            System.out.println("Sensitive: [REDACTED for non-admins]");
        }
    }

    private static boolean checkCsrf(String provided, String expected) {
        return provided != null && provided.equals(expected);
    }

    private static boolean consumeToken(String clientId) {
        TokenBucket bucket = LIMITERS.computeIfAbsent(clientId, k -> new TokenBucket(10, 1.0));
        return bucket.tryConsume();
    }

    private static boolean hasRole(String username, String role) {
        if (username == null) return false;
        String r = USERS.get(username);
        return role.equals(r);
    }

    private static boolean isSafeFilename(String filename) {
        if (filename == null || filename.isEmpty()) return false;
        if (filename.contains("..") || filename.contains("/") || filename.contains("\\")) return false;
        return filename.matches("^[A-Za-z0-9._-]{1,128}$");
    }

    private static String sanitizeFilename(String filename) {
        return filename.replaceAll("[^A-Za-z0-9._-]", "_");
    }

    private static class TokenBucket {
        private final int capacity;
        private final double refillPerSecond;
        private double tokens;
        private long lastRefillEpochSec;

        TokenBucket(int capacity, double refillPerSecond) {
            this.capacity = capacity;
            this.refillPerSecond = refillPerSecond;
            this.tokens = capacity;
            this.lastRefillEpochSec = Instant.now().getEpochSecond();
        }

        synchronized boolean tryConsume() {
            long now = Instant.now().getEpochSecond();
            long elapsed = now - lastRefillEpochSec;
            if (elapsed > 0) {
                tokens = Math.min(capacity, tokens + elapsed * refillPerSecond);
                lastRefillEpochSec = now;
            }
            if (tokens >= 1.0) {
                tokens -= 1.0;
                return true;
            }
            return false;
        }
    }
}
