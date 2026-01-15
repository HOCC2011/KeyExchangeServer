import com.sun.net.httpserver.*;
import javax.crypto.Cipher;
import javax.xml.parsers.DocumentBuilderFactory;
import javax.xml.parsers.DocumentBuilder;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.w3c.dom.Document;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.util.Arrays;
import org.w3c.dom.Element;
import java.io.ByteArrayInputStream;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.OAEPParameterSpec;
import javax.crypto.spec.PSource;
import javax.crypto.spec.SecretKeySpec;
import java.io.*;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.security.KeyFactory;
import java.security.PublicKey;
import java.security.SecureRandom;
import java.security.spec.MGF1ParameterSpec;
import java.security.spec.X509EncodedKeySpec;
import java.util.*;
import org.bouncycastle.asn1.*;
import java.security.*;

public class Main {

    // 16-byte key for AES-128
    static byte[] AESKey = new byte[]{0x66, 0x73, (byte) 0x98, (byte) 0xA6, (byte) 0xB3, 0x09, 0x6E, (byte) 0xE5, 0x33, 0x6C, (byte) 0x80, (byte) 0x95, 0x12, 0x77, (byte) 0xD7, 0x50};

    private static final int GCM_TAG_SIZE = 128;
    private static final long KM_KEY_FORMAT_RAW = 3L;

    private static final long KM_PURPOSE_ENCRYPT = 0L;
    private static final long KM_PURPOSE_DECRYPT = 1L;
    private static final int KM_ALGORITHM_AES = 32;
    private static final long KM_MODE_CBC = 2L;
    private static final long KM_MODE_ECB = 1L;
    private static final long KM_PAD_PKCS7 = 64L;
    private static final long KM_PAD_NONE = 1L;

    private static final int KM_TAG_PURPOSE = 1;
    private static final int KM_TAG_ALGORITHM = 2;
    private static final int KM_TAG_KEY_SIZE = 3;
    private static final int KM_TAG_BLOCK_MODE = 4;
    private static final int KM_TAG_PADDING = 6;
    private static final int KM_TAG_NO_AUTH_REQUIRED = 503;

    public static void main(String[] args) throws Exception {
        Security.addProvider(new BouncyCastleProvider());
        HttpServer localHttpServer = HttpServer.create(new InetSocketAddress(9800), 0);
        localHttpServer.createContext("/GetKey", new GetKeyHandler());
        localHttpServer.setExecutor(null);
        localHttpServer.start();
        System.out.println("Server running at http://localhost:9800/");
    }

    static class GetKeyHandler implements HttpHandler {
        public void handle(HttpExchange exchange) throws IOException {
            System.out.println("Processing Request...");
            if (exchange.getRequestMethod().equalsIgnoreCase("POST")) {
                try {
                    InputStream is = exchange.getRequestBody();
                    StringBuilder sb = new StringBuilder();

                    try (BufferedReader reader = new BufferedReader(new InputStreamReader(is, StandardCharsets.UTF_8))) {
                        String line;
                        while ((line = reader.readLine()) != null) {
                            sb.append(line);
                        }
                    }

                    String xml = sb.toString();
                    String rsaHex = "";
                    String cert = "";

                    //System.out.println("Received xml: " + xml);
                    System.out.println("Received xml, length: " + xml.length());
                    try {
                        DocumentBuilderFactory factory = DocumentBuilderFactory.newInstance();
                        DocumentBuilder builder = factory.newDocumentBuilder();
                        Document doc = builder.parse(new ByteArrayInputStream(xml.getBytes()));

                        // Get the root element
                        Element root = doc.getDocumentElement();

                        // Access attributes by name
                        rsaHex = root.getAttribute("Data");
                        cert = root.getAttribute("Cert");

                        //System.out.println("RSA Key: " + rsaHex);
                        //System.out.println("Cert: " + cert);

                    } catch (Exception e) {
                        e.printStackTrace();
                    }

                    // Create the Secure Wrapped Package
                    if (isSecureEnvironment(cert) == true){
                        String response = requestWrappedMasterKey(rsaHex, AESKey);
                        exchange.sendResponseHeaders(200, response.length());
                        OutputStream os = exchange.getResponseBody();
                        os.write(response.getBytes());
                        os.close();
                    } else {
                        String response = "Incorrect certificate.";
                        exchange.sendResponseHeaders(403, response.length());
                        OutputStream os = exchange.getResponseBody();
                        os.write(response.getBytes());
                        os.close();
                    }

                    System.out.println("Securely wrapped key sent successfully.");
                } catch (Exception e) {
                    e.printStackTrace();
                    exchange.sendResponseHeaders(500, 0);
                }
            }
        }
    }

    public static String requestWrappedMasterKey(String publicKeyHex, byte[] AESKey) throws Exception {
        byte[] publicKeyInBytes = hexStringToByteArray(publicKeyHex);
        X509EncodedKeySpec keySpec = new X509EncodedKeySpec(publicKeyInBytes);
        KeyFactory keyFactory = KeyFactory.getInstance("RSA");
        PublicKey publicKey = keyFactory.generatePublic(keySpec);

        byte[] wrappedKey = wrapKey(publicKey, AESKey);
        return Base64.getEncoder().encodeToString(wrappedKey);
    }

    private static byte[] wrapKey(PublicKey publicKey, byte[] keyMaterial) throws Exception {
        long WRAPPED_FORMAT_VERSION = 0L;

        byte[] aesKeyBytes = new byte[32]; // Ephemeral wrapping key (can remain 256)
        new SecureRandom().nextBytes(aesKeyBytes);

        OAEPParameterSpec spec = new OAEPParameterSpec(
                "SHA-256", "MGF1", MGF1ParameterSpec.SHA1, PSource.PSpecified.DEFAULT
        );

        Cipher rsaCipher = Cipher.getInstance("RSA/ECB/OAEPPadding");
        rsaCipher.init(Cipher.ENCRYPT_MODE, publicKey, spec);
        byte[] encryptedEphemeralKeys = rsaCipher.doFinal(aesKeyBytes);

        byte[] iv = new byte[12];
        new SecureRandom().nextBytes(iv);

        ASN1EncodableVector descriptionItems = new ASN1EncodableVector();
        descriptionItems.add(new ASN1Integer(KM_KEY_FORMAT_RAW));
        descriptionItems.add(makeAesKeyAuthList()); // This now returns 128-bit tag
        DERSequence wrappedKeyDescription = new DERSequence(descriptionItems);

        SecretKeySpec secretKeySpec = new SecretKeySpec(aesKeyBytes, "AES");
        GCMParameterSpec gcmParameterSpec = new GCMParameterSpec(GCM_TAG_SIZE, iv);
        byte[] aad = wrappedKeyDescription.getEncoded();

        Cipher aesCipher = Cipher.getInstance("AES/GCM/NoPadding");
        aesCipher.init(Cipher.ENCRYPT_MODE, secretKeySpec, gcmParameterSpec);
        aesCipher.updateAAD(aad);
        byte[] encryptedSecureKeyWithTag = aesCipher.doFinal(keyMaterial);

        int len = encryptedSecureKeyWithTag.length;
        int tagSize = GCM_TAG_SIZE / 8;
        byte[] tag = Arrays.copyOfRange(encryptedSecureKeyWithTag, len - tagSize, len);
        byte[] encryptedSecureKey = Arrays.copyOfRange(encryptedSecureKeyWithTag, 0, len - tagSize);

        ASN1EncodableVector items = new ASN1EncodableVector();
        items.add(new ASN1Integer(WRAPPED_FORMAT_VERSION));
        items.add(new DEROctetString(encryptedEphemeralKeys));
        items.add(new DEROctetString(iv));
        items.add(wrappedKeyDescription);
        items.add(new DEROctetString(encryptedSecureKey));
        items.add(new DEROctetString(tag));

        return new DERSequence(items).getEncoded(ASN1Encoding.DER);
    }

    public static boolean isSecureEnvironment(String rawCertString) {
        try {
            // 1. Clean the XML/List string format
            // Your log shows: "[Base64, Base64...]"
            String cleaned = rawCertString.trim();
            if (cleaned.startsWith("[") && cleaned.endsWith("]")) {
                cleaned = cleaned.substring(1, cleaned.length() - 1);
            }

            // Split by comma and take the first one (the leaf certificate)
            String[] certParts = cleaned.split(",");
            String leafBase64 = certParts[0].trim();

            // 2. Parse Certificate
            byte[] decodedCert = Base64.getDecoder().decode(leafBase64);
            CertificateFactory factory = CertificateFactory.getInstance("X.509");
            X509Certificate cert = (X509Certificate) factory.generateCertificate(
                    new ByteArrayInputStream(decodedCert)
            );

            // 3. Extract Attestation Extension (OID: 1.3.6.1.4.1.11129.2.1.17)
            byte[] attestationExtension = cert.getExtensionValue("1.3.6.1.4.1.11129.2.1.17");
            if (attestationExtension == null) return false;

            // 4. Parse ASN.1 structure
            ASN1InputStream asn1In = new ASN1InputStream(attestationExtension);
            byte[] sequenceBytes = ((ASN1OctetString) asn1In.readObject()).getOctets();

            ASN1Sequence seq = (ASN1Sequence) new ASN1InputStream(sequenceBytes).readObject();

            // The Security Levels are ASN1Enumerated
            // Index 1: attestationSecurityLevel
            // Index 3: keymasterSecurityLevel
            int attestationLevel = ((ASN1Enumerated) seq.getObjectAt(1)).getValue().intValue();
            int keymasterLevel = ((ASN1Enumerated) seq.getObjectAt(3)).getValue().intValue();

            // Verification: 1 = TEE, 2 = StrongBox
            boolean isSecure = (attestationLevel >= 1 && keymasterLevel >= 1);

            System.out.println("Attestation Level: " + attestationLevel);
            System.out.println("Keymaster Level: " + keymasterLevel);

            return isSecure;

        } catch (Exception e) {
            System.err.println("Security Check Error: " + e.getMessage());
            return false;
        }
    }

    private static int removeTagType(int tag) {
        int kmTagTypeMask = 0x0FFFFFFF;
        return tag & kmTagTypeMask;
    }

    private static DERSequence makeAesKeyAuthList() {
        ASN1EncodableVector allPurposes = new ASN1EncodableVector();
        allPurposes.add(new ASN1Integer(KM_PURPOSE_ENCRYPT));
        allPurposes.add(new ASN1Integer(KM_PURPOSE_DECRYPT));
        DERSet purposeSet = new DERSet(allPurposes);
        DERTaggedObject purpose = new DERTaggedObject(true, removeTagType(KM_TAG_PURPOSE), purposeSet);

        DERTaggedObject algorithm = new DERTaggedObject(true, removeTagType(KM_TAG_ALGORITHM),
                new ASN1Integer(KM_ALGORITHM_AES));

        // CHANGED: Key Size updated to 128
        DERTaggedObject keySize = new DERTaggedObject(true, removeTagType(KM_TAG_KEY_SIZE),
                new ASN1Integer(128L));

        ASN1EncodableVector allBlockModes = new ASN1EncodableVector();
        allBlockModes.add(new ASN1Integer(KM_MODE_ECB));
        allBlockModes.add(new ASN1Integer(KM_MODE_CBC));
        DERSet blockModeSet = new DERSet(allBlockModes);
        DERTaggedObject blockMode = new DERTaggedObject(true, removeTagType(KM_TAG_BLOCK_MODE), blockModeSet);

        ASN1EncodableVector allPaddings = new ASN1EncodableVector();
        allPaddings.add(new ASN1Integer(KM_PAD_PKCS7));
        allPaddings.add(new ASN1Integer(KM_PAD_NONE));
        DERSet paddingSet = new DERSet(allPaddings);
        DERTaggedObject padding = new DERTaggedObject(true, removeTagType(KM_TAG_PADDING), paddingSet);

        DERTaggedObject noAuthRequired = new DERTaggedObject(true, removeTagType(KM_TAG_NO_AUTH_REQUIRED),
                DERNull.INSTANCE);

        ASN1EncodableVector allItems = new ASN1EncodableVector();
        allItems.add(purpose);
        allItems.add(algorithm);
        allItems.add(keySize);
        allItems.add(blockMode);
        allItems.add(padding);
        allItems.add(noAuthRequired);

        return new DERSequence(allItems);
    }

    private static String bytesToHex(byte[] bytes) {
        StringBuilder sb = new StringBuilder();
        for (byte b : bytes) sb.append(String.format("%02X", b));
        return sb.toString();
    }

    public static byte[] hexStringToByteArray(String s) {
        int len = s.length();
        byte[] data = new byte[len / 2];
        for (int i = 0; i < len; i += 2) {
            data[i / 2] = (byte) ((Character.digit(s.charAt(i), 16) << 4) + Character.digit(s.charAt(i + 1), 16));
        }
        return data;
    }
}