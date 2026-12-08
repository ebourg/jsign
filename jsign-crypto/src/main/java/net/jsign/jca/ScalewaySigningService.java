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
import java.net.URLEncoder;
import java.security.GeneralSecurityException;
import java.security.KeyStoreException;
import java.security.UnrecoverableKeyException;
import java.security.cert.Certificate;
import java.util.ArrayList;
import java.util.Base64;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.function.Function;

import net.jsign.DigestAlgorithm;

/**
 * Signing service using the Scaleway Key Manager API. The key alias is either the id of the key (UUID)
 * or its name. The digest algorithm is imposed by the algorithm of the key (for example SHA-256 for
 * a <tt>rsa_pkcs1_4096_sha256</tt> key and SHA-384 for a <tt>ec_p384_sha384</tt> key). The certificates
 * aren't stored by the service and must be provided separately.
 *
 * @since 8.0
 * @see <a href="https://www.scaleway.com/en/developers/api/key-manager/">Scaleway Key Manager API</a>
 */
public class ScalewaySigningService implements SigningService {

    /** Source for the certificates */
    private final Function<String, Certificate[]> certificateStore;

    private final RESTClient client;

    /**
     * Creates a new Scaleway signing service.
     *
     * @param region           the region holding the keys (for example <tt>fr-par</tt>)
     * @param secretKey        the secret key of the Scaleway API key
     * @param certificateStore provides the certificate chain for the keys
     */
    public ScalewaySigningService(String region, String secretKey, Function<String, Certificate[]> certificateStore) {
        this("https://api.scaleway.com", region, secretKey, certificateStore);
    }

    ScalewaySigningService(String endpoint, String region, String secretKey, Function<String, Certificate[]> certificateStore) {
        this.certificateStore = certificateStore;
        this.client = new RESTClient(endpoint + "/key-manager/v1alpha1/regions/" + region)
                .authentication(conn -> conn.setRequestProperty("X-Auth-Token", secretKey))
                .errorHandler(response -> {
                    StringBuilder message = new StringBuilder(String.valueOf(response.get("message")));
                    if (response.get("help_message") != null) {
                        message.append(": ").append(response.get("help_message"));
                    }
                    if (response.get("resource_id") != null) {
                        message.append(": ").append(response.get("resource")).append(" ").append(response.get("resource_id"));
                    }
                    return message.toString();
                });
    }

    @Override
    public String getName() {
        return "Scaleway";
    }

    @Override
    public List<String> aliases() throws KeyStoreException {
        List<String> aliases = new ArrayList<>();

        try {
            for (Map<?, ?> key : getKeys(null)) {
                String algorithm = (String) ((Map<?, ?>) key.get("usage")).get("asymmetric_signing");
                if ("enabled".equals(key.get("state")) && isSupported(algorithm)) {
                    aliases.add((String) key.get("name"));
                }
            }
        } catch (IOException e) {
            throw new KeyStoreException("Unable to retrieve the Scaleway keys", e);
        }

        return aliases;
    }

    /**
     * Tells if the algorithm of a key is supported (RSA PKCS#1 and ECDSA).
     */
    private boolean isSupported(String algorithm) {
        return algorithm.startsWith("rsa_pkcs1_") || algorithm.startsWith("ec_");
    }

    /**
     * Returns the signing keys of the region, optionally filtered by name.
     */
    private List<Map<?, ?>> getKeys(String name) throws IOException {
        String query = "/keys?scheduled_for_deletion=false&usage=asymmetric_signing&page_size=100";
        if (name != null) {
            query += "&name=" + URLEncoder.encode(name, "UTF-8");
        }

        List<Map<?, ?>> keys = new ArrayList<>();
        Map<String, ?> response = client.get(query);
        for (Object key : (Object[]) response.get("keys")) {
            keys.add((Map<?, ?>) key);
        }
        return keys;
    }

    @Override
    public Certificate[] getCertificateChain(String alias) {
        return certificateStore.apply(alias);
    }

    @Override
    public SigningServicePrivateKey getPrivateKey(String alias, char[] password) throws UnrecoverableKeyException {
        Map<?, ?> key;

        try {
            if (alias.matches("[0-9a-fA-F]{8}(-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}")) {
                key = client.get("/keys/" + alias);
            } else {
                // the alias is not a key id, look for the key with this name (the names are unique in a region)
                List<Map<?, ?>> keys = getKeys(alias);
                if (keys.isEmpty()) {
                    throw new UnrecoverableKeyException("Scaleway key '" + alias + "' not found");
                }
                key = keys.get(0);
            }
        } catch (IOException e) {
            throw (UnrecoverableKeyException) new UnrecoverableKeyException("Unable to fetch the Scaleway key '" + alias + "'").initCause(e);
        }

        // the algorithm defines the type of the key and the digest algorithm (for example rsa_pkcs1_4096_sha256)
        String algorithm = (String) ((Map<?, ?>) key.get("usage")).get("asymmetric_signing");
        if (algorithm == null) {
            throw new UnrecoverableKeyException("The Scaleway key '" + alias + "' isn't a signing key");
        }
        if (!isSupported(algorithm)) {
            throw new UnrecoverableKeyException("The Scaleway key '" + alias + "' uses an unsupported algorithm (" + algorithm + ")");
        }

        SigningServicePrivateKey privateKey = new SigningServicePrivateKey((String) key.get("id"), algorithm.startsWith("rsa") ? "RSA" : "EC", this);
        privateKey.getProperties().put("algorithm", algorithm);
        return privateKey;
    }

    @Override
    public byte[] sign(SigningServicePrivateKey privateKey, String algorithm, byte[] data) throws GeneralSecurityException {
        DigestAlgorithm digestAlgorithm = DigestAlgorithm.of(algorithm.substring(0, algorithm.toLowerCase().indexOf("with")));

        // the digest algorithm is imposed by the key
        String keyAlgorithm = (String) privateKey.getProperties().get("algorithm");
        if (digestAlgorithm != DigestAlgorithm.of(keyAlgorithm.substring(keyAlgorithm.lastIndexOf('_') + 1))) {
            throw new GeneralSecurityException("The digest algorithm " + digestAlgorithm.id + " isn't supported by the Scaleway key '" + privateKey.getId() + "' (" + keyAlgorithm + ")");
        }

        data = digestAlgorithm.getMessageDigest().digest(data);

        Map<String, Object> request = new HashMap<>();
        request.put("digest", Base64.getEncoder().encodeToString(data));

        try {
            Map<String, ?> response = client.post("/keys/" + privateKey.getId() + "/sign", JsonWriter.format(request));
            return Base64.getDecoder().decode((String) response.get("signature"));
        } catch (IOException e) {
            throw new GeneralSecurityException("Signing operation failed with the Scaleway key '" + privateKey.getId() + "'", e);
        }
    }
}
