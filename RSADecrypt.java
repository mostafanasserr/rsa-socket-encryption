import java.io.DataInputStream;
import java.net.ServerSocket;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyFactory;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.spec.PKCS8EncodedKeySpec;
import java.security.spec.X509EncodedKeySpec;
import javax.crypto.Cipher;

public class RSADecrypt {

    private static final int PORT = 5050;

    public static void main(String[] args) throws Exception {
        PrivateKey receiverPrivate = loadPrivateKey("receiver_private.key");
        PublicKey  senderPublic    = loadPublicKey("sender_public.key");

        try (ServerSocket serverSocket = new ServerSocket(PORT)) {
            System.out.println("Listening on port " + PORT + "...");

            while (true) {
                try (Socket client = serverSocket.accept();
                     DataInputStream in = new DataInputStream(client.getInputStream())) {

                    System.out.println("\n--- Connection from " + client.getInetAddress() + " ---");

                    byte modeMarker = in.readByte();
                    int len = in.readInt();
                    byte[] cipherBytes = in.readNBytes(len);

                    String modeName = (modeMarker == 0x02) ? "double" : "single";
                    System.out.println("Mode: " + modeName);
                    System.out.println("Received ciphertext (" + cipherBytes.length + " bytes): " + hex(cipherBytes));

                    Cipher rsa = Cipher.getInstance("RSA/ECB/PKCS1Padding");

                    rsa.init(Cipher.DECRYPT_MODE, receiverPrivate);
                    byte[] afterOuter = rsa.doFinal(cipherBytes);

                    byte[] plainBytes;
                    if (modeMarker == 0x02) {
                        System.out.println("After outer decrypt (" + afterOuter.length + " bytes): " + hex(afterOuter));
                        rsa.init(Cipher.DECRYPT_MODE, senderPublic);
                        plainBytes = rsa.doFinal(afterOuter);
                    } else {
                        plainBytes = afterOuter;
                    }

                    String plaintext = new String(plainBytes, StandardCharsets.UTF_8);
                    System.out.println("Decrypted plaintext: " + plaintext);
                } catch (Exception e) {
                    System.err.println("Error handling client: " + e.getMessage());
                }
            }
        }
    }

    private static PublicKey loadPublicKey(String path) throws Exception {
        byte[] bytes = Files.readAllBytes(Path.of(path));
        return KeyFactory.getInstance("RSA")
                .generatePublic(new X509EncodedKeySpec(bytes));
    }

    private static PrivateKey loadPrivateKey(String path) throws Exception {
        byte[] bytes = Files.readAllBytes(Path.of(path));
        return KeyFactory.getInstance("RSA")
                .generatePrivate(new PKCS8EncodedKeySpec(bytes));
    }

    private static String hex(byte[] b) {
        StringBuilder sb = new StringBuilder(b.length * 2);
        for (byte x : b) sb.append(String.format("%02X", x));
        return sb.toString();
    }
}
