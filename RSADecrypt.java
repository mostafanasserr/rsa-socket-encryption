// DataInputStream lets us read structured data (bytes, ints) that the sender wrote with DataOutputStream
import java.io.DataInputStream;
// ServerSocket is what makes this program act as a server — it listens for incoming connections
import java.net.ServerSocket;
// Socket represents an individual connection from a client (the sender)
import java.net.Socket;
// StandardCharsets.UTF_8 so we decode the final plaintext bytes back into a proper string
import java.nio.charset.StandardCharsets;
// Files and Path for reading the key files we generated earlier
import java.nio.file.Files;
import java.nio.file.Path;
// these classes let us reconstruct actual key objects from the raw bytes stored in files
import java.security.KeyFactory;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.spec.PKCS8EncodedKeySpec;
import java.security.spec.X509EncodedKeySpec;
// Cipher handles the RSA decryption — same class the sender used for encryption
import javax.crypto.Cipher;

/**
 * This is the RECEIVER (server) side of the system.
 * It sits and listens on port 5050, waiting for encrypted messages from the sender.
 * When a message arrives, it figures out whether single or double encryption was used,
 * then decrypts accordingly and prints the original plaintext.
 *
 * You need to run this BEFORE the sender, otherwise the sender has nothing to connect to.
 */
public class RSADecrypt {

    // the port we listen on — must match the one in RSAEncrypt
    private static final int PORT = 5050;

    public static void main(String[] args) throws Exception {

        // load the keys we'll need:
        //   - receiver's private key: to unwrap the outer encryption layer
        //   - sender's public key: to verify the inner layer in double mode (proves it's really from them)
        PrivateKey receiverPrivate = loadPrivateKey("receiver_private.key");
        PublicKey  senderPublic    = loadPublicKey("sender_public.key");

        // start listening on our port — the try-with-resources makes sure we clean up properly
        try (ServerSocket serverSocket = new ServerSocket(PORT)) {
            System.out.println("Listening on port " + PORT + "...");

            // infinite loop so the server keeps running and can handle multiple messages
            // each iteration handles one client connection
            while (true) {
                // accept() blocks here until a sender connects, then we get a Socket for that connection
                // wrapping it in try-with-resources so both the socket and stream close automatically
                try (Socket client = serverSocket.accept();
                     DataInputStream in = new DataInputStream(client.getInputStream())) {

                    System.out.println("\n--- Connection from " + client.getInetAddress() + " ---");

                    // first byte from the sender tells us which encryption mode was used:
                    //   0x02 = double encryption (signed + encrypted)
                    //   0x01 = single encryption (encrypted only)
                    byte modeMarker = in.readByte();

                    // next 4 bytes are an int telling us how many bytes of ciphertext to expect
                    int len = in.readInt();

                    // now read exactly that many bytes of ciphertext
                    byte[] cipherBytes = in.readNBytes(len);

                    // just for logging — show the user what mode and how much data we got
                    String modeName = (modeMarker == 0x02) ? "double" : "single";
                    System.out.println("Mode: " + modeName);
                    System.out.println("Received ciphertext (" + cipherBytes.length + " bytes): " + hex(cipherBytes));

                    // set up RSA cipher for decryption (same algorithm settings as the sender used)
                    Cipher rsa = Cipher.getInstance("RSA/ECB/PKCS1Padding");

                    // STEP 1 (always): decrypt the outer layer using our private key
                    // this undoes the encryption that the sender did with our public key
                    rsa.init(Cipher.DECRYPT_MODE, receiverPrivate);
                    byte[] afterOuter = rsa.doFinal(cipherBytes);

                    byte[] plainBytes;
                    if (modeMarker == 0x02) {
                        // STEP 2 (double mode only): decrypt the inner layer using sender's public key
                        // this verifies the sender's identity — only someone with the sender's private key
                        // could have created this inner layer, so it acts as a signature
                        System.out.println("After outer decrypt (" + afterOuter.length + " bytes): " + hex(afterOuter));
                        rsa.init(Cipher.DECRYPT_MODE, senderPublic);
                        plainBytes = rsa.doFinal(afterOuter);
                    } else {
                        // single mode — the outer decrypt already gave us the plaintext, we're done
                        plainBytes = afterOuter;
                    }

                    // convert the raw bytes back into a readable string and show the result
                    String plaintext = new String(plainBytes, StandardCharsets.UTF_8);
                    System.out.println("Decrypted plaintext: " + plaintext);

                } catch (Exception e) {
                    // if something goes wrong with one client, print the error but keep the server running
                    // so it can still accept future connections
                    System.err.println("Error handling client: " + e.getMessage());
                }
            }
        }
    }

    /**
     * Loads a public key from a file. The file should contain raw X.509 encoded bytes
     * (which is exactly what RSAGenKey saved).
     */
    private static PublicKey loadPublicKey(String path) throws Exception {
        byte[] bytes = Files.readAllBytes(Path.of(path));
        return KeyFactory.getInstance("RSA")
                .generatePublic(new X509EncodedKeySpec(bytes));
    }

    /**
     * Loads a private key from a file. Private keys are stored in PKCS#8 format,
     * so we use PKCS8EncodedKeySpec to tell KeyFactory how to interpret the bytes.
     */
    private static PrivateKey loadPrivateKey(String path) throws Exception {
        byte[] bytes = Files.readAllBytes(Path.of(path));
        return KeyFactory.getInstance("RSA")
                .generatePrivate(new PKCS8EncodedKeySpec(bytes));
    }

    /**
     * Turns bytes into a readable hex string for printing.
     * Encrypted data is just raw bytes that look like garbage in the console,
     * so hex gives us a clean way to see what's actually there.
     */
    private static String hex(byte[] b) {
        StringBuilder sb = new StringBuilder(b.length * 2);
        for (byte x : b) sb.append(String.format("%02X", x));
        return sb.toString();
    }
}
