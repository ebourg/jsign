/*
 * Copyright 2026 Emmanuel Bourg
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

package net.jsign.jca;

import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.KeyStoreException;
import java.security.MessageDigest;
import java.security.UnrecoverableKeyException;
import java.security.cert.Certificate;
import java.security.cert.CertificateEncodingException;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.util.ArrayList;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import org.bouncycastle.asn1.x500.RDN;
import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.asn1.x500.style.BCStyle;
import org.bouncycastle.util.encoders.Hex;

import net.jsign.DigestAlgorithm;

/**
 * Signing service using the Certum cloud signing service (also known as SimplySign). The keys and the certificates
 * are held by virtual cards identified by their number. The service gives access to the certificates of one card,
 * the alias of a certificate is either its common name, its SHA-1 fingerprint in hexadecimal or the beginning
 * of the fingerprint.
 *
 * @since 8.0
 */
public class CertumCloudSigningService implements SigningService {

    /** The card number or null to use the only card available */
    private String card;

    /** The valid certificates indexed by fingerprint */
    private Map<String, X509Certificate> certificates;

    private final RESTClient client;

    /** The certificate chain provided, or null to fetch the certificates from the card */
    private final Certificate[] chain;

    /**
     * Creates a new Certum cloud signing service.
     *
     * @param card        the card number or null if the account has only one card
     * @param credentials the Certum credentials
     */
    public CertumCloudSigningService(String card, CertumCloudCredentials credentials) {
        this(card, credentials, null);
    }

    /**
     * Creates a new Certum cloud signing service using the certificate provided instead of fetching it from the card.
     *
     * @param card        the card number or null if the account has only one card
     * @param credentials the Certum credentials
     * @param chain       the certificate chain starting with the certificate of the key, or null to fetch the certificates from the card
     */
    public CertumCloudSigningService(String card, CertumCloudCredentials credentials, Certificate[] chain) {
        this("https://cloudsign.webnotarius.pl", card, credentials, chain);
    }

    CertumCloudSigningService(String endpoint, String card, CertumCloudCredentials credentials, Certificate[] chain) {
        this.card = card;
        this.chain = chain;
        this.client = new RESTClient(endpoint)
                .authentication(conn -> {
                    conn.setRequestProperty("Accept", "application/json");
                    try {
                        conn.setRequestProperty("Authorization", "Bearer " + credentials.getAccessToken());
                    } catch (IOException e) {
                        throw new RuntimeException("Unable to get the Certum access token", e);
                    }
                })
                .errorHandler(response -> String.valueOf(response.get("message")));
    }

    @Override
    public String getName() {
        return "CertumCloud";
    }

    /**
     * Returns the numbers of the active cards.
     */
    List<String> getCards() throws KeyStoreException {
        List<String> cards = new ArrayList<>();
        try {
            Map<String, ?> response = client.get("/scs2/cards?historical=false");
            for (Object element : (Object[]) response.get("result")) {
                Map<?, ?> card = (Map<?, ?>) element;
                if ("ACTIVE".equals(card.get("status"))) {
                    cards.add(String.valueOf(card.get("cardNo")));
                }
            }
        } catch (IOException e) {
            throw new KeyStoreException("Unable to retrieve the Certum cloud cards", e);
        }

        return cards;
    }

    /**
     * Returns the card number to use.
     */
    private String getCard() throws KeyStoreException {
        if (card == null) {
            List<String> cards = getCards();
            if (cards.isEmpty()) {
                throw new KeyStoreException("No Certum cloud card found");
            } else if (cards.size() > 1) {
                throw new KeyStoreException("Several Certum cloud cards are available, the card number must be specified (" + String.join(", ", cards) + ")");
            }

            card = cards.get(0);
        }

        return card;
    }

    /**
     * Returns the valid certificates indexed by fingerprint.
     */
    private Map<String, X509Certificate> getCertificates() throws KeyStoreException {
        if (certificates == null) {
            String card = chain == null ? getCard() : this.card;
            try {
                CertificateFactory factory = CertificateFactory.getInstance("X.509");
                MessageDigest digest = MessageDigest.getInstance("SHA-1");

                Map<String, X509Certificate> result = new LinkedHashMap<>();

                if (chain != null) {
                    // the certificate is provided, the card isn't queried
                    result.put(Hex.toHexString(digest.digest(chain[0].getEncoded())), (X509Certificate) chain[0]);
                    certificates = result;
                    return certificates;
                }

                Map<String, ?> response = client.get("/scs2/cards/" + card + "/certificates?extended=true");
                for (Object element : (Object[]) response.get("certificates")) {
                    Map<?, ?> entry = (Map<?, ?>) element;
                    if ("VALID".equals(entry.get("status"))) {
                        // the certificate is PEM encoded, and then base64 encoded
                        byte[] pem = Base64.getDecoder().decode((String) entry.get("certificate"));
                        X509Certificate certificate = (X509Certificate) factory.generateCertificate(new ByteArrayInputStream(pem));
                        String fingerprint = Hex.toHexString(digest.digest(certificate.getEncoded()));

                        result.put(fingerprint, certificate);
                    }
                }

                certificates = result;
            } catch (IOException | GeneralSecurityException e) {
                throw new KeyStoreException("Unable to retrieve the certificates of the Certum cloud card '" + card + "'", e);
            }
        }

        return certificates;
    }

    @Override
    public List<String> aliases() throws KeyStoreException {
        return new ArrayList<>(getCertificates().keySet());
    }

    @Override
    public Certificate[] getCertificateChain(String alias) throws KeyStoreException {
        Map<String, X509Certificate> certificates = getCertificates();

        // look for a certificate with the common name specified
        for (X509Certificate certificate : certificates.values()) {
            if (alias.equalsIgnoreCase(getCommonName(certificate))) {
                return new Certificate[] { certificate };
            }
        }

        String fingerprint = alias.toLowerCase();
        X509Certificate certificate = certificates.get(fingerprint);
        if (certificate == null) {
            // look for the certificates with a fingerprint starting with the alias
            List<String> matches = new ArrayList<>();
            for (String candidate : certificates.keySet()) {
                if (!fingerprint.isEmpty() && candidate.startsWith(fingerprint)) {
                    matches.add(candidate);
                }
            }

            if (matches.isEmpty()) {
                return null;
            } else if (matches.size() > 1) {
                throw new KeyStoreException("Several certificates match the fingerprint '" + alias + "' on the Certum cloud card '" + card + "' (" + String.join(", ", matches) + ")");
            }

            certificate = certificates.get(matches.get(0));
        }

        return new Certificate[] { certificate };
    }

    /**
     * Returns the common name of the subject of the certificate.
     */
    private String getCommonName(X509Certificate certificate) {
        RDN[] names = X500Name.getInstance(certificate.getSubjectX500Principal().getEncoded()).getRDNs(BCStyle.CN);
        return names[0].getFirst().getValue().toString();
    }

    @Override
    public SigningServicePrivateKey getPrivateKey(String alias, char[] password) throws UnrecoverableKeyException {
        try {
            Certificate[] chain = getCertificateChain(alias);
            if (chain == null) {
                throw new UnrecoverableKeyException("No certificate found under the alias '" + alias + "' on the Certum cloud card '" + card + "'");
            }
            String algorithm = chain[0].getPublicKey().getAlgorithm();
            return new SigningServicePrivateKey(alias, algorithm, this);
        } catch (KeyStoreException e) {
            throw (UnrecoverableKeyException) new UnrecoverableKeyException("Unable to fetch the key of the Certum certificate '" + alias + "'").initCause(e);
        }
    }

    @Override
    public byte[] sign(SigningServicePrivateKey privateKey, String algorithm, byte[] data) throws GeneralSecurityException {
        if (!algorithm.toUpperCase().endsWith("WITHRSA")) {
            throw new GeneralSecurityException("Unsupported signing algorithm for the Certum cloud service: " + algorithm);
        }

        DigestAlgorithm digestAlgorithm = DigestAlgorithm.of(algorithm.substring(0, algorithm.toLowerCase().indexOf("with")));
        String digest = Hex.toHexString(digestAlgorithm.getMessageDigest().digest(data));

        try {
            Certificate[] chain = getCertificateChain(privateKey.getId());
            if (chain == null) {
                throw new KeyStoreException("No certificate found under the alias '" + privateKey.getId() + "' on the Certum cloud card '" + card + "'");
            }

            // the key is specified by the certificate sent along with the request (PEM encoded, and then base64 encoded)
            Map<String, Object> request = new LinkedHashMap<>();
            request.put("keyAlgorithm", "RSA");
            request.put("digestType", digestAlgorithm.name());
            request.put("digests", new String[] { digest });
            request.put("certificate", Base64.getEncoder().encodeToString(toPEM(chain[0]).getBytes(StandardCharsets.US_ASCII)));

            Map<String, ?> response = client.post("/scs-sign/card/" + getCard() + "/sign", JsonWriter.format(request));

            Map<?, ?> result = (Map<?, ?>) ((Object[]) response.get("result"))[0];
            return Hex.decode((String) result.values().iterator().next());

        } catch (IOException e) {
            throw new GeneralSecurityException("Signing operation failed with the Certum certificate '" + privateKey.getId() + "'", e);
        }
    }

    private String toPEM(Certificate certificate) throws CertificateEncodingException {
        return "-----BEGIN CERTIFICATE-----\n"
                + Base64.getMimeEncoder(64, new byte[] { '\n' }).encodeToString(certificate.getEncoded())
                + "\n-----END CERTIFICATE-----";
    }
}
