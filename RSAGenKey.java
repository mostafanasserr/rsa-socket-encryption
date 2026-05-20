import java.io.FileOutputStream;
import java.security.Key;
import java.security.KeyPair;
import java.security.KeyPairGenerator;

public class RSAGenKey {

    public static void main(String[] args) throws Exception {
        KeyPairGenerator gen = KeyPairGenerator.getInstance("RSA");

        gen.initialize(1024);
        KeyPair senderPair = gen.generateKeyPair();

        gen.initialize(2048);
        KeyPair receiverPair = gen.generateKeyPair();

        save(senderPair.getPublic(),  "sender_public.key");
        save(senderPair.getPrivate(), "sender_private.key");
        save(receiverPair.getPublic(),  "receiver_public.key");
        save(receiverPair.getPrivate(), "receiver_private.key");

        System.out.println("Key generation complete.");
        System.out.println("  sender_public.key   (RSA 1024-bit, X.509)");
        System.out.println("  sender_private.key  (RSA 1024-bit, PKCS#8)");
        System.out.println("  receiver_public.key  (RSA 2048-bit, X.509)");
        System.out.println("  receiver_private.key (RSA 2048-bit, PKCS#8)");
    }

    private static void save(Key key, String path) throws Exception {
        try (FileOutputStream out = new FileOutputStream(path)) {
            out.write(key.getEncoded());
        }
    }
}
