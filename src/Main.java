import com.sun.net.httpserver.*;
import javax.crypto.Cipher;
import javax.xml.parsers.DocumentBuilderFactory;
import javax.xml.parsers.DocumentBuilder;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.w3c.dom.Document;
import java.security.cert.Certificate;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.security.interfaces.RSAPublicKey;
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

    private static final List<String> GOOGLE_ROOT_CERTS_HEX = List.of("30820222308201A8A00302010202110084A9D0297B0EB58AE7FF0E80DE760605300A06082A8648CE3D0403033052311C301A06035504030C134B6579204174746573746174696F6E204341313110300E060355040B0C07416E64726F696431133011060355040A0C0A476F6F676C65204C4C43310B3009060355040613025553301E170D3235303731373232333231385A170D3335303731353232333231385A3052311C301A06035504030C134B6579204174746573746174696F6E204341313110300E060355040B0C07416E64726F696431133011060355040A0C0A476F6F676C65204C4C43310B30090603550406130255533076301006072A8648CE3D020106052B810400220362000423DA23714EDF3E5B050A3C72E8846ACE078EA0AD1BF98B15F453D0CB08B2C3C110453909F6EDEAC1F9C8E031A848B941A829535C97E07C2719BECEB416290D3079EEE1F911CCE6DF803914D8A3577B34FDFD143E5EF36C9713C7AC70A8C211ABA3423040300F0603551D130101FF040530030101FF300E0603551D0F0101FF040403020106301D0603551D0E041604145232BB2CFB46439BDCD681A90E6566E03441EA40300A06082A8648CE3D0403030368003065023044DF8CF3BF1F0A91791D824BBA74656A03FCB1ECEA10E2E36DA8A627C71146982F1C06953F522DD8E4569CF4514391E70231008A06CB118A447553A6AA46445889B5010E393A7FFACD46731798B91DB387FF34950CAEF6F0050A3E84E005DCFA8B2646");

    private static final String BC_PROVIDER = BouncyCastleProvider.PROVIDER_NAME;

    private static final String KEY_ATTESTATION_OID = "1.3.6.1.4.1.11129.2.1.17";

    // SecurityLevel enum values: Software = 0, TrustedEnvironment = 1, StrongBox = 2
    private static final int SECURITY_LEVEL_STRONGBOX = 2;

    // AuthorizationList tag index for RootOfTrust
    private static final int TAG_AUTH_ROOT_OF_TRUST = 704;

    // Keymaster / KeyMint tag & enum constants (replace with your project's constants if defined elsewhere)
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
                    if (isSecureEnvironment(cert, rsaHex)){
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

    //Wrap key verification
    private static PublicKey parseRsaPublicKey(byte[] keyBytes) throws Exception {
        Log.c("parseRsaPublicKey: enter, keyBytes.length=" + (keyBytes == null ? "null" : keyBytes.length));
        KeyFactory keyFactory = KeyFactory.getInstance("RSA", BC_PROVIDER);

        try {
            Log.c("parseRsaPublicKey: attempting X509EncodedKeySpec parsing");
            PublicKey key = keyFactory.generatePublic(new X509EncodedKeySpec(keyBytes));
            Log.c("parseRsaPublicKey: X509EncodedKeySpec parsing succeeded, algo=" + key.getAlgorithm());
            return key;
        } catch (Exception e) {
            Log.c("parseRsaPublicKey: X509EncodedKeySpec parsing failed (" + e.getMessage() + ")");
            throw new IllegalArgumentException("Unsupported RSA public key encoding", e);
        }
    }

    public static boolean isSecureEnvironment(String rawCertString, String rawPublicKeyString) {
        Log.c("isSecureEnvironment: enter, rawCertLen=" + (rawCertString == null ? "null" : rawCertString.length())
                + ", rawPubKeyLen=" + (rawPublicKeyString == null ? "null" : rawPublicKeyString.length())
                + ", trustedRootHexCount=" + GOOGLE_ROOT_CERTS_HEX.size());

        if (rawCertString == null || rawCertString.isBlank()
                || rawPublicKeyString == null || rawPublicKeyString.isBlank()
                || GOOGLE_ROOT_CERTS_HEX.isEmpty()) {
            Log.c("isSecureEnvironment: invalid/empty inputs or empty trusted roots, returning false");
            return false;
        }

        try {
            CertificateFactory certFactory = CertificateFactory.getInstance("X.509", BC_PROVIDER);

            String[] certHexParts = rawCertString.split("\\|");
            Log.c("isSecureEnvironment: split rawCertString into " + certHexParts.length + " certificate(s)");
            List<X509Certificate> chain = new ArrayList<>(certHexParts.length);
            for (int i = 0; i < certHexParts.length; i++) {
                String hexCert = certHexParts[i];
                byte[] der = hexStringToByteArray(hexCert.trim());
                Log.c("isSecureEnvironment: parsing cert[" + i + "], derLength=" + der.length);
                java.security.cert.Certificate parsed = certFactory.generateCertificate(new ByteArrayInputStream(der));
                if (!(parsed instanceof X509Certificate)) {
                    Log.c("isSecureEnvironment: cert[" + i + "] is not an X509Certificate (" + parsed.getClass().getName() + "), returning false");
                    return false;
                }
                X509Certificate x509 = (X509Certificate) parsed;
                Log.c("isSecureEnvironment: parsed cert[" + i + "] subject=" + x509.getSubjectX500Principal()
                        + ", issuer=" + x509.getIssuerX500Principal());
                chain.add(x509);
            }

            List<X509Certificate> trustedRoots = new ArrayList<>(GOOGLE_ROOT_CERTS_HEX.size());
            for (int i = 0; i < GOOGLE_ROOT_CERTS_HEX.size(); i++) {
                String rootHex = GOOGLE_ROOT_CERTS_HEX.get(i);
                Certificate rootCert = certFactory.generateCertificate(
                        new ByteArrayInputStream(hexStringToByteArray(rootHex.trim()))
                );
                if (rootCert instanceof X509Certificate) {
                    X509Certificate x509Root = (X509Certificate) rootCert;
                    Log.c("isSecureEnvironment: loaded trustedRoot[" + i + "] subject=" + x509Root.getSubjectX500Principal());
                    trustedRoots.add(x509Root);
                } else {
                    Log.c("isSecureEnvironment: trustedRoot[" + i + "] is not an X509Certificate, skipping");
                }
            }
            Log.c("isSecureEnvironment: total trustedRoots loaded=" + trustedRoots.size());

            if (!verifyChainToTrustedRoot(chain, trustedRoots)) {
                Log.c("isSecureEnvironment: verifyChainToTrustedRoot failed, returning false");
                return false;
            }
            Log.c("isSecureEnvironment: certificate chain verified against trusted root");

            X509Certificate leafCert = chain.get(0);
            byte[] expectedPubKeyBytes = hexStringToByteArray(rawPublicKeyString.trim());
            Log.c("isSecureEnvironment: checking leafCert public key against expected key (len=" + expectedPubKeyBytes.length + ")");
            if (!matchesPublicKey(leafCert.getPublicKey(), expectedPubKeyBytes)) {
                Log.c("isSecureEnvironment: matchesPublicKey failed, returning false");
                return false;
            }
            Log.c("isSecureEnvironment: leafCert public key matched");

            byte[] extBytes = leafCert.getExtensionValue(KEY_ATTESTATION_OID);
            if (extBytes == null) {
                Log.c("isSecureEnvironment: key attestation extension (" + KEY_ATTESTATION_OID + ") not found on leafCert, returning false");
                return false;
            }
            Log.c("isSecureEnvironment: found key attestation extension, extBytes.length=" + extBytes.length);

            boolean result = hasStrongBoxAndLockedDevice(extBytes);
            Log.c("isSecureEnvironment: hasStrongBoxAndLockedDevice returned " + result);
            return result;
        } catch (Exception e) {
            Log.c("isSecureEnvironment: exception occurred: " + e.getClass().getName() + ": " + e.getMessage());
            e.printStackTrace();
            return false;
        }
    }

    private static boolean verifyChainToTrustedRoot(List<X509Certificate> chain, List<X509Certificate> trustedRoots) {
        Log.c("verifyChainToTrustedRoot: enter, chain.size=" + chain.size() + ", trustedRoots.size=" + trustedRoots.size());
        try {
            for (int i = 0; i < chain.size() - 1; i++) {
                X509Certificate current = chain.get(i);
                X509Certificate issuer = chain.get(i + 1);
                Log.c("verifyChainToTrustedRoot: validating cert[" + i + "] (" + current.getSubjectX500Principal()
                        + ") against issuer cert[" + (i + 1) + "] (" + issuer.getSubjectX500Principal() + ")");
                current.checkValidity();
                Log.c("verifyChainToTrustedRoot: cert[" + i + "] validity period OK");
                verifySignature(current, issuer.getPublicKey());
                Log.c("verifyChainToTrustedRoot: cert[" + i + "] signature verified by cert[" + (i + 1) + "]");
            }

            X509Certificate topCert = chain.get(chain.size() - 1);
            Log.c("verifyChainToTrustedRoot: checking topCert (" + topCert.getSubjectX500Principal() + ") against trustedRoots");
            for (int i = 0; i < trustedRoots.size(); i++) {
                X509Certificate root = trustedRoots.get(i);
                try {
                    Log.c("verifyChainToTrustedRoot: trying trustedRoot[" + i + "] (" + root.getSubjectX500Principal() + ")");
                    verifySignature(topCert, root.getPublicKey());
                    Log.c("verifyChainToTrustedRoot: topCert verified by trustedRoot[" + i + "], returning true");
                    return true;
                } catch (Exception ignored) {
                    Log.c("verifyChainToTrustedRoot: trustedRoot[" + i + "] did not verify topCert (" + ignored.getMessage() + ")");
                }
            }
            Log.c("verifyChainToTrustedRoot: no trusted root verified topCert, returning false");
            return false;
        } catch (Exception e) {
            Log.c("verifyChainToTrustedRoot: exception during chain verification: " + e.getClass().getName() + ": " + e.getMessage());
            return false;
        }
    }

    private static void verifySignature(X509Certificate cert, PublicKey issuerKey) throws Exception {
        Log.c("verifySignature: verifying cert=" + cert.getSubjectX500Principal() + " with issuerKey algo=" + issuerKey.getAlgorithm());
        try {
            cert.verify(issuerKey, BC_PROVIDER);
            Log.c("verifySignature: verified with BC_PROVIDER");
        } catch (Exception e) {
            Log.c("verifySignature: BC_PROVIDER verification failed (" + e.getMessage() + "), retrying with default provider");
            cert.verify(issuerKey);
            Log.c("verifySignature: verified with default provider");
        }
    }

    private static boolean matchesPublicKey(PublicKey certKey, byte[] expectedKeyBytes) {
        Log.c("matchesPublicKey: enter, certKeyAlgo=" + certKey.getAlgorithm()
                + ", certKeyEncodedLen=" + (certKey.getEncoded() == null ? "null" : certKey.getEncoded().length)
                + ", expectedKeyBytesLen=" + (expectedKeyBytes == null ? "null" : expectedKeyBytes.length));

        if (MessageDigest.isEqual(certKey.getEncoded(), expectedKeyBytes)) {
            Log.c("matchesPublicKey: direct encoded key match succeeded, returning true");
            return true;
        }

        if (certKey instanceof RSAPublicKey) {
            try {
                PublicKey parsedExpected = parseRsaPublicKey(expectedKeyBytes);
                if (parsedExpected instanceof RSAPublicKey) {
                    RSAPublicKey rsaCert = (RSAPublicKey) certKey;
                    RSAPublicKey rsaExpected = (RSAPublicKey) parsedExpected;
                    boolean rsaMatch = rsaCert.getModulus().equals(rsaExpected.getModulus())
                            && rsaCert.getPublicExponent().equals(rsaExpected.getPublicExponent());
                    Log.c("matchesPublicKey: RSAPublicKey modulus/exponent check result=" + rsaMatch);
                    return rsaMatch;
                }
            } catch (Exception e) {
                Log.c("matchesPublicKey: RSAPublicKey comparison failed (" + e.getMessage() + ")");
            }
        }

        return false;
    }

    private static boolean hasStrongBoxAndLockedDevice(byte[] extensionValueOctetString) throws Exception {
        Log.c("hasStrongBoxAndLockedDevice: enter, extensionValueOctetString.length=" + extensionValueOctetString.length);

        byte[] keyDescriptionDer;
        try (ASN1InputStream outerIn = new ASN1InputStream(extensionValueOctetString)) {
            ASN1OctetString outerOctet = (ASN1OctetString) outerIn.readObject();
            keyDescriptionDer = outerOctet.getOctets();
            Log.c("hasStrongBoxAndLockedDevice: unwrapped outer ASN1OctetString, keyDescriptionDer.length=" + keyDescriptionDer.length);
        }

        ASN1Sequence keyDescription;
        try (ASN1InputStream innerIn = new ASN1InputStream(keyDescriptionDer)) {
            ASN1Primitive obj = innerIn.readObject();
            if (!(obj instanceof ASN1Sequence)) {
                Log.c("hasStrongBoxAndLockedDevice: inner object is not ASN1Sequence (" + (obj == null ? "null" : obj.getClass().getName()) + "), returning false");
                return false;
            }
            keyDescription = (ASN1Sequence) obj;
            Log.c("hasStrongBoxAndLockedDevice: parsed keyDescription ASN1Sequence, size=" + keyDescription.size());
        }

        if (keyDescription.size() < 8) {
            Log.c("hasStrongBoxAndLockedDevice: keyDescription too short, size=" + keyDescription.size());
            return false;
        }

        ASN1Encodable secLevelObj = keyDescription.getObjectAt(1);
        ASN1Encodable hwEnforcedObj = keyDescription.getObjectAt(7);

        if (!(secLevelObj instanceof ASN1Enumerated) || !(hwEnforcedObj instanceof ASN1Sequence)) {
            Log.c("hasStrongBoxAndLockedDevice: unexpected types at index 1 (" + secLevelObj.getClass().getSimpleName()
                    + ") or index 7 (" + hwEnforcedObj.getClass().getSimpleName() + "), returning false");
            return false;
        }

        int attestationSecurityLevel = ((ASN1Enumerated) secLevelObj).getValue().intValue();
        ASN1Sequence hardwareEnforced = (ASN1Sequence) hwEnforcedObj;
        Log.c("hasStrongBoxAndLockedDevice: attestationSecurityLevel=" + attestationSecurityLevel
                + ", hardwareEnforced.size=" + hardwareEnforced.size());

        if (attestationSecurityLevel != SECURITY_LEVEL_STRONGBOX) {
            Log.c("hasStrongBoxAndLockedDevice: attestationSecurityLevel=" + attestationSecurityLevel
                    + " (expected " + SECURITY_LEVEL_STRONGBOX + "), returning false");
            return false;
        }

        for (int i = 0; i < hardwareEnforced.size(); i++) {
            Object item = hardwareEnforced.getObjectAt(i);
            if (item instanceof ASN1TaggedObject) {
                ASN1TaggedObject tagged = (ASN1TaggedObject) item;
                if (tagged.getTagNo() == TAG_AUTH_ROOT_OF_TRUST) {
                    ASN1Primitive baseObj = tagged.getBaseObject().toASN1Primitive();
                    Log.c("hasStrongBoxAndLockedDevice: found TAG_AUTH_ROOT_OF_TRUST at index " + i + ", baseObjType=" + baseObj.getClass().getSimpleName());
                    ASN1Sequence rootOfTrustSeq;
                    if (baseObj instanceof ASN1Sequence) {
                        rootOfTrustSeq = (ASN1Sequence) baseObj;
                    } else if (baseObj instanceof ASN1OctetString) {
                        ASN1OctetString octets = (ASN1OctetString) baseObj;
                        try (ASN1InputStream rotIn = new ASN1InputStream(octets.getOctets())) {
                            ASN1Primitive rotObj = rotIn.readObject();
                            if (!(rotObj instanceof ASN1Sequence)) {
                                Log.c("hasStrongBoxAndLockedDevice: unwrapped RootOfTrust is not ASN1Sequence, returning false");
                                return false;
                            }
                            rootOfTrustSeq = (ASN1Sequence) rotObj;
                        }
                    } else {
                        Log.c("hasStrongBoxAndLockedDevice: unexpected RootOfTrust baseObjType=" + baseObj.getClass().getName() + ", returning false");
                        return false;
                    }

                    if (rootOfTrustSeq.size() >= 2 && rootOfTrustSeq.getObjectAt(1) instanceof ASN1Boolean) {
                        boolean isLocked = ((ASN1Boolean) rootOfTrustSeq.getObjectAt(1)).isTrue();
                        Log.c("hasStrongBoxAndLockedDevice: deviceLocked=" + isLocked + ", returning " + isLocked);
                        return isLocked;
                    }
                }
            }
        }

        Log.c("hasStrongBoxAndLockedDevice: TAG_AUTH_ROOT_OF_TRUST not found or invalid, returning false");
        return false;
    }

    //Key Wrapping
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

    private static int removeTagType(int tag) {
        int kmTagTypeMask = 0x0FFFFFFF;
        return tag & kmTagTypeMask;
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