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

import java.io.IOException;
import java.math.BigInteger;
import java.net.URLEncoder;
import java.security.GeneralSecurityException;
import java.security.InvalidAlgorithmParameterException;
import java.security.KeyStoreException;
import java.security.UnrecoverableKeyException;
import java.security.cert.Certificate;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Base64;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.function.Function;
import java.util.stream.Collectors;

import org.bouncycastle.crypto.signers.StandardDSAEncoding;

import net.jsign.DigestAlgorithm;

/**
 * Signing service using the OVHcloud Key Management Service. The key alias is either the id of the key (UUID)
 * or its name. The certificates aren't stored by the service and must be provided separately.
 *
 * @since 8.0
 * @see <a href="https://docs.ovhcloud.com/en/guides/manage-and-operate/kms/kms-usage">Using OVHcloud Key Management Service</a>
 */
public class OVHCloudSigningService implements SigningService {

    /** Source for the certificates */
    private final Function<String, Certificate[]> certificateStore;

    private final RESTClient client;

    /** Mapping between Java and OVHcloud signing algorithms. */
    private final Map<String, String> algorithmMapping = new HashMap<>();
    {
        algorithmMapping.put("SHA256withRSA", "RS256");
        algorithmMapping.put("SHA384withRSA", "RS384");
        algorithmMapping.put("SHA512withRSA", "RS512");
        algorithmMapping.put("SHA256withECDSA", "ES256");
        algorithmMapping.put("SHA384withECDSA", "ES384");
        algorithmMapping.put("SHA512withECDSA", "ES512");
    }

    /**
     * Creates a new OVHcloud signing service.
     *
     * @param region           the region of the KMS domain, either the short name (e.g. <tt>eu-west-gra</tt>),
     *                         or the full URL (e.g. <tt>https://eu-west-gra.okms.ovh.net</tt>)
     * @param domain           the id of the KMS domain
     * @param credentials      the OVHcloud credentials
     * @param certificateStore provides the certificate chain for the keys
     */
    public OVHCloudSigningService(String region, String domain, OVHCloudCredentials credentials, Function<String, Certificate[]> certificateStore) {
        String endpoint = region.startsWith("http") ? region : "https://" + region + ".okms.ovh.net";
        this.certificateStore = certificateStore;
        this.client = new RESTClient(endpoint + "/api/" + domain + "/v1")
                .authentication(conn -> {
                    try {
                        conn.setRequestProperty("Authorization", "Bearer " + credentials.getAccessToken());
                    } catch (IOException e) {
                        throw new RuntimeException("Unable to get the OVHcloud access token", e);
                    }
                })
                .errorHandler(response -> Arrays.stream((Object[]) response.get("errors")).map(String::valueOf).collect(Collectors.joining(", ")));
    }

    @Override
    public String getName() {
        return "OVHCloud";
    }

    @Override
    public List<String> aliases() throws KeyStoreException {
        List<String> aliases = new ArrayList<>();

        try {
            for (Map<?, ?> key : getKeys()) {
                aliases.add((String) key.get("name"));
            }
        } catch (IOException e) {
            throw new KeyStoreException("Unable to retrieve the OVHcloud keys", e);
        }

        return aliases;
    }

    /**
     * Returns the active signing keys of the domain.
     */
    private List<Map<?, ?>> getKeys() throws IOException {
        List<Map<?, ?>> keys = new ArrayList<>();

        String token = "";
        do {
            Map<String, ?> response = client.get("/servicekey?state=active" + (token.isEmpty() ? "" : "&continuation-token=" + URLEncoder.encode(token, "UTF-8")));
            for (Object key : (Object[]) response.get("objects_list")) {
                if (isSigningKey((Map<?, ?>) key)) {
                    keys.add((Map<?, ?>) key);
                }
            }
            token = Boolean.TRUE.equals(response.get("is_truncated")) ? (String) response.get("continuation_token") : "";
        } while (!token.isEmpty());

        return keys;
    }

    /**
     * Tells if the key can be used for signing.
     */
    private boolean isSigningKey(Map<?, ?> key) {
        return Arrays.asList((Object[]) key.get("operations")).contains("sign");
    }

    @Override
    public Certificate[] getCertificateChain(String alias) {
        return certificateStore.apply(alias);
    }

    @Override
    public SigningServicePrivateKey getPrivateKey(String alias, char[] password) throws UnrecoverableKeyException {
        Map<?, ?> key = null;

        try {
            if (alias.matches("[0-9a-fA-F]{8}(-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}")) {
                key = client.get("/servicekey/" + alias);
                if (!isSigningKey(key)) {
                    throw new UnrecoverableKeyException("The OVHcloud key '" + alias + "' isn't a signing key");
                }
            } else {
                // the alias is not a key id, look for the key with this name
                for (Map<?, ?> k : getKeys()) {
                    if (alias.equals(k.get("name"))) {
                        key = k;
                        break;
                    }
                }
                if (key == null) {
                    throw new UnrecoverableKeyException("OVHcloud key '" + alias + "' not found");
                }
            }
        } catch (IOException e) {
            throw (UnrecoverableKeyException) new UnrecoverableKeyException("Unable to fetch the OVHcloud key '" + alias + "'").initCause(e);
        }

        return new SigningServicePrivateKey((String) key.get("id"), (String) key.get("type"), this);
    }

    @Override
    public byte[] sign(SigningServicePrivateKey privateKey, String algorithm, byte[] data) throws GeneralSecurityException {
        String alg = algorithmMapping.get(algorithm);
        if (alg == null) {
            throw new InvalidAlgorithmParameterException("Unsupported signing algorithm: " + algorithm);
        }

        DigestAlgorithm digestAlgorithm = DigestAlgorithm.of(algorithm.substring(0, algorithm.toLowerCase().indexOf("with")));
        data = digestAlgorithm.getMessageDigest().digest(data);

        Map<String, Object> request = new LinkedHashMap<>();
        request.put("message", Base64.getEncoder().encodeToString(data));
        request.put("alg", alg);
        request.put("isdigest", true);

        try {
            Map<String, ?> response = client.post("/servicekey/" + privateKey.getId() + "/sign", JsonWriter.format(request));
            byte[] signature = Base64.getDecoder().decode((String) response.get("signature"));
            return alg.startsWith("ES") ? toEcdsaSigValue(signature) : signature;
        } catch (IOException e) {
            throw new GeneralSecurityException("Signing operation failed with the OVHcloud key '" + privateKey.getId() + "'", e);
        }
    }

    /**
     * ECDSA signatures are returned as two integers, r and s, concatenated together (IEEE P1363 format).
     * This method wraps the two integers into an Ecdsa-Sig-Value ASN.1 structure (RFC 3279, sec 2.2.3).
     */
    private byte[] toEcdsaSigValue(byte[] p1363signature) throws IOException {
        BigInteger r = new BigInteger(1, Arrays.copyOfRange(p1363signature, 0, p1363signature.length / 2));
        BigInteger s = new BigInteger(1, Arrays.copyOfRange(p1363signature, p1363signature.length / 2, p1363signature.length));

        return StandardDSAEncoding.INSTANCE.encode(null, r, s);
    }
}
