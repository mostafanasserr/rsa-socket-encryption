import java.io.BufferedReader;
import java.io.DataOutputStream;
import java.io.InputStreamReader;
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

public class RSAEncrypt {

    private static final String HOST = "localhost";
    private static final int PORT = 5050;
    private static final int NAME_LENGTH = 10;

    public static void main(String[] args) throws Exception {
        String mode = (args.length > 0) ? args[0].toLowerCase() : "double";
        if (!mode.equals("single") && !mode.equals("double")) {
            System.err.println("Usage: java RSAEncrypt [single|double]   (default: double)");
            System.exit(1);
        }

        String plaintext = promptForName();
        byte[] plainBytes = plaintext.getBytes(StandardCharsets.UTF_8);

        System.out.println("Mode: " + mode);
        System.out.println("Plaintext: " + plaintext);

        Cipher rsa = Cipher.getInstance("RSA/ECB/PKCS1Padding");
        byte[] cipherBytes;

        if (mode.equals("double")) {
            PrivateKey senderPrivate  = loadPrivateKey("sender_private.key");
            PublicKey  receiverPublic = loadPublicKey("receiver_public.key");

            rsa.init(Cipher.ENCRYPT_MODE, senderPrivate);
            byte[] inner = rsa.doFinal(plainBytes);
            System.out.println("After inner encrypt (sender's private, " + inner.length + " bytes): " + hex(inner));

            rsa.init(Cipher.ENCRYPT_MODE, receiverPublic);
            cipherBytes = rsa.doFinal(inner);
        } else {
            PublicKey receiverPublic = loadPublicKey("receiver_public.key");
            rsa.init(Cipher.ENCRYPT_MODE, receiverPublic);
            cipherBytes = rsa.doFinal(plainBytes);
        }

        System.out.println("Ciphertext (" + cipherBytes.length + " bytes): " + hex(cipherBytes));

        byte marker = (byte) (mode.equals("double") ? 0x02 : 0x01);

        try (Socket socket = new Socket(HOST, PORT);
             DataOutputStream out = new DataOutputStream(socket.getOutputStream())) {
            out.writeByte(marker);
            out.writeInt(cipherBytes.length);
            out.write(cipherBytes);
            out.flush();
            System.out.println("Sent ciphertext to " + HOST + ":" + PORT);
        }
    }

    private static String promptForName() throws Exception {
        BufferedReader reader = new BufferedReader(new InputStreamReader(System.in));
        while (true) {
            System.out.print("Enter a " + NAME_LENGTH + "-character name: ");
            String line = reader.readLine();
            if (line == null) {
                throw new RuntimeException("No input received.");
            }
            if (line.length() == NAME_LENGTH) {
                return line;
            }
            System.out.println("  -> '" + line + "' has " + line.length()
                    + " characters; must be exactly " + NAME_LENGTH + ".");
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
