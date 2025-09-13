import java.security.SecureRandom;
import java.util.Base64;

public class OneTimePad {
    public static void main(String[] args) {
        String plaintext = "MY NAME IS UNKNOWN";
        byte[] ptBytes = plaintext.getBytes();

        // Generate a random pad with the same length as plaintext
        byte[] pad = new byte[ptBytes.length];
        SecureRandom random = new SecureRandom();
        random.nextBytes(pad);

        // Encrypt: XOR plaintext with pad
        byte[] cipher = xorBytes(ptBytes, pad);

        // Show results in Base64
        System.out.println("Plaintext : " + plaintext);
        System.out.println("Pad       : " + Base64.getEncoder().encodeToString(pad));
        System.out.println("Cipher    : " + Base64.getEncoder().encodeToString(cipher));

        // Decrypt: XOR ciphertext with pad
        byte[] recovered = xorBytes(cipher, pad);
        System.out.println("Decrypted : " + new String(recovered));
    }

    private static byte[] xorBytes(byte[] a, byte[] b) {
        if (a.length != b.length) throw new IllegalArgumentException("Lengths must match");
        byte[] out = new byte[a.length];
        for (int i = 0; i < a.length; i++) {
            out[i] = (byte) (a[i] ^ b[i]);
        }
        return out;
    }
}
