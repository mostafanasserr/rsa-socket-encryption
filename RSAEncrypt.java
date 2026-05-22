// BufferedReader lets us read text input from the user line by line
import java.io.BufferedReader;
// DataOutputStream gives us handy methods to send primitive types (bytes, ints) over the network
import java.io.DataOutputStream;
// wraps the raw byte stream from System.in so BufferedReader can work with it
import java.io.InputStreamReader;
// Socket is how we connect to the receiver's server over TCP
import java.net.Socket;
// StandardCharsets.UTF_8 makes sure we convert strings to bytes consistently
import java.nio.charset.StandardCharsets;
// Files and Path let us read the key files from disk
import java.nio.file.Files;
import java.nio.file.Path;
// KeyFactory rebuilds actual key objects from the raw bytes we saved earlier
import java.security.KeyFactory;
import java.security.PrivateKey;
import java.security.PublicKey;
// these specs tell KeyFactory what format the key bytes are in
import java.security.spec.PKCS8EncodedKeySpec;
import java.security.spec.X509EncodedKeySpec;
// Cipher is the main class that does the actual RSA encryption/decryption
import javax.crypto.Cipher;

/**
 * This is the SENDER (client) side of the system.
 * It asks the user for a 10-character name, encrypts it using RSA, and sends
 * the encrypted bytes to the receiver's server over a TCP socket.
 *
 * Supports two modes:
 *   - "single": just encrypts with the receiver's public key (confidentiality only)
 *   - "double": first signs with sender's private key, THEN encrypts with receiver's
 *               public key (gives you both confidentiality AND authentication)
 */
public class RSAEncrypt {

    // where the receiver's server is running
    private static final String HOST = "localhost";
    // port number must match what RSADecrypt is listening on
    private static final int PORT = 5050;
    // we require exactly 10 characters — this is a project constraint
    private static final int NAME_LENGTH = 10;

    public static void main(String[] args) throws Exception {

        // check if the user passed "single" or "double" as a command-line argument
        // if they didn't pass anything, we default to "double" (the more secure mode)
        String mode = (args.length > 0) ? args[0].toLowerCase() : "double";
        if (!mode.equals("single") && !mode.equals("double")) {
            System.err.println("Usage: java RSAEncrypt [single|double]   (default: double)");
            System.exit(1);
        }

        // ask the user to type in a name (must be exactly 10 chars)
        String plaintext = promptForName();
        // convert the name string into raw bytes so we can encrypt it
        byte[] plainBytes = plaintext.getBytes(StandardCharsets.UTF_8);

        System.out.println("Mode: " + mode);
        System.out.println("Plaintext: " + plaintext);

        // set up the RSA cipher — ECB mode with PKCS1 padding is the standard approach
        Cipher rsa = Cipher.getInstance("RSA/ECB/PKCS1Padding");
        byte[] cipherBytes;

        if (mode.equals("double")) {
            // --- DOUBLE ENCRYPTION (the fancy one) ---
            // we need the sender's private key (for signing) and receiver's public key (for encrypting)
            PrivateKey senderPrivate  = loadPrivateKey("sender_private.key");
            PublicKey  receiverPublic = loadPublicKey("receiver_public.key");

            // STEP 1: "sign" the message by encrypting with sender's private key
            // this proves the message actually came from us, because only we have this key
            rsa.init(Cipher.ENCRYPT_MODE, senderPrivate);
            byte[] inner = rsa.doFinal(plainBytes);
            System.out.println("After inner encrypt (sender's private, " + inner.length + " bytes): " + hex(inner));

            // STEP 2: wrap that signed blob with the receiver's public key
            // now only the receiver can open the outer layer (confidentiality)
            rsa.init(Cipher.ENCRYPT_MODE, receiverPublic);
            cipherBytes = rsa.doFinal(inner);
        } else {
            // --- SINGLE ENCRYPTION (simpler, confidentiality only) ---
            // just encrypt directly with the receiver's public key, no signing involved
            PublicKey receiverPublic = loadPublicKey("receiver_public.key");
            rsa.init(Cipher.ENCRYPT_MODE, receiverPublic);
            cipherBytes = rsa.doFinal(plainBytes);
        }

        System.out.println("Ciphertext (" + cipherBytes.length + " bytes): " + hex(cipherBytes));

        // we use a marker byte to tell the receiver which mode we used:
        //   0x02 = double encryption, 0x01 = single encryption
        // this way the receiver knows whether it needs to do one or two decryption steps
        byte marker = (byte) (mode.equals("double") ? 0x02 : 0x01);

        // open a TCP connection to the receiver and send everything
        try (Socket socket = new Socket(HOST, PORT);
             DataOutputStream out = new DataOutputStream(socket.getOutputStream())) {

            out.writeByte(marker);             // first byte: which mode
            out.writeInt(cipherBytes.length);  // next 4 bytes: how long the ciphertext is
            out.write(cipherBytes);            // then the actual encrypted data
            out.flush();                       // make sure everything gets sent right away

            System.out.println("Sent ciphertext to " + HOST + ":" + PORT);
        }
    }

    /**
     * Keeps asking the user for a name until they type one that's exactly 10 characters.
     * We loop because people will inevitably type the wrong length.
     */
    private static String promptForName() throws Exception {
        BufferedReader reader = new BufferedReader(new InputStreamReader(System.in));
        while (true) {
            System.out.print("Enter a " + NAME_LENGTH + "-character name: ");
            String line = reader.readLine();
            // readLine returns null if the input stream is closed (like if someone pipes in nothing)
            if (line == null) {
                throw new RuntimeException("No input received.");
            }
            if (line.length() == NAME_LENGTH) {
                return line;  // perfect, that's exactly what we need
            }
            // tell them what went wrong and loop back to ask again
            System.out.println("  -> '" + line + "' has " + line.length()
                    + " characters; must be exactly " + NAME_LENGTH + ".");
        }
    }

    /**
     * Reads a public key file from disk and reconstructs the PublicKey object.
     * The file is expected to be in X.509 format (which is what KeyPairGenerator saves by default).
     */
    private static PublicKey loadPublicKey(String path) throws Exception {
        byte[] bytes = Files.readAllBytes(Path.of(path));
        return KeyFactory.getInstance("RSA")
                .generatePublic(new X509EncodedKeySpec(bytes));
    }

    /**
     * Same idea as loadPublicKey, but for private keys.
     * Private keys use PKCS#8 format instead of X.509.
     */
    private static PrivateKey loadPrivateKey(String path) throws Exception {
        byte[] bytes = Files.readAllBytes(Path.of(path));
        return KeyFactory.getInstance("RSA")
                .generatePrivate(new PKCS8EncodedKeySpec(bytes));
    }

    /**
     * Converts a byte array into a hex string so we can print it in a readable way.
     * For example, the bytes [0x4A, 0x7F] become "4A7F".
     * Without this we'd just see garbled characters in the console.
     */
    private static String hex(byte[] b) {
        StringBuilder sb = new StringBuilder(b.length * 2);
        for (byte x : b) sb.append(String.format("%02X", x));
        return sb.toString();
    }
}
