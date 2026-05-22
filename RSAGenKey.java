// we need FileOutputStream to write the generated keys into actual files on disk
import java.io.FileOutputStream;
// Key is the parent interface for both public and private keys — lets us handle them the same way
import java.security.Key;
// KeyPair is basically just a container that holds one public key and one private key together
import java.security.KeyPair;
// this is the thing that actually generates RSA key pairs for us
import java.security.KeyPairGenerator;

/**
 * This class handles generating the RSA keys that the sender and receiver will use.
 * You need to run this FIRST before anything else, because without the key files
 * the encryption and decryption programs won't have anything to work with.
 *
 * It creates 4 files total:
 *   - sender_public.key & sender_private.key   (1024-bit, used for signing in double mode)
 *   - receiver_public.key & receiver_private.key (2048-bit, used for the actual encryption)
 */
public class RSAGenKey {

    public static void main(String[] args) throws Exception {

        // grab an RSA key pair generator from Java's built-in crypto library
        KeyPairGenerator gen = KeyPairGenerator.getInstance("RSA");

        // the sender's keys are 1024-bit — this is smaller because they're only used
        // for signing (proving identity), not for protecting the actual message content
        gen.initialize(1024);
        KeyPair senderPair = gen.generateKeyPair();

        // the receiver's keys are 2048-bit — stronger because these are what actually
        // protect the confidentiality of the message during transmission
        gen.initialize(2048);
        KeyPair receiverPair = gen.generateKeyPair();

        // now we save all four keys to separate files so the other programs can load them
        save(senderPair.getPublic(),  "sender_public.key");
        save(senderPair.getPrivate(), "sender_private.key");
        save(receiverPair.getPublic(),  "receiver_public.key");
        save(receiverPair.getPrivate(), "receiver_private.key");

        // just letting the user know what we created and the specs of each key
        System.out.println("Key generation complete.");
        System.out.println("  sender_public.key   (RSA 1024-bit, X.509)");
        System.out.println("  sender_private.key  (RSA 1024-bit, PKCS#8)");
        System.out.println("  receiver_public.key  (RSA 2048-bit, X.509)");
        System.out.println("  receiver_private.key (RSA 2048-bit, PKCS#8)");
    }

    /**
     * Helper method to save a key to a file.
     * key.getEncoded() gives us the raw bytes of the key in its standard format
     * (X.509 for public keys, PKCS#8 for private keys), and we just dump those
     * bytes straight into the file.
     */
    private static void save(Key key, String path) throws Exception {
        try (FileOutputStream out = new FileOutputStream(path)) {
            out.write(key.getEncoded());
        }
    }
}
