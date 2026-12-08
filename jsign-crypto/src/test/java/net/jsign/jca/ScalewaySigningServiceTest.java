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

import java.io.File;
import java.io.FileReader;
import java.security.GeneralSecurityException;
import java.security.KeyStoreException;
import java.security.UnrecoverableKeyException;
import java.security.cert.Certificate;
import java.util.Arrays;
import java.util.Base64;
import java.util.List;

import org.junit.After;
import org.junit.Before;
import org.junit.Test;

import net.jsign.CertificateChain;

import static net.jadler.Jadler.*;
import static org.hamcrest.CoreMatchers.*;
import static org.junit.Assert.*;

public class ScalewaySigningServiceTest {

    private static final String KEY_ID = "7c1d8a52-3e4f-4b6a-9d0c-2f5e8b1a6c93";

    private static final String KEYS_PATH = "/key-manager/v1alpha1/regions/fr-par/keys";

    @Before
    public void setUp() {
        initJadler().withDefaultResponseStatus(404);
    }

    @After
    public void tearDown() {
        closeJadler();
    }

    private SigningService getTestService() {
        return new ScalewaySigningService("http://localhost:" + port(), "fr-par", "secret", alias -> {
            try {
                return CertificateChain.load(new File("target/test-classes/keystores/jsign-test-certificate-full-chain.pem")).toArray();
            } catch (Exception e) {
                throw new RuntimeException("Failed to load the certificate", e);
            }
        });
    }

    @Test
    public void testGetName() {
        assertEquals("name", "Scaleway", getTestService().getName());
    }

    @Test
    public void testGetAliases() throws Exception {
        onRequest()
                .havingMethodEqualTo("GET")
                .havingPathEqualTo(KEYS_PATH)
                .havingQueryStringEqualTo("scheduled_for_deletion=false&usage=asymmetric_signing&page_size=100")
                .havingHeaderEqualTo("X-Auth-Token", "secret")
                .respond()
                .withStatus(200)
                .withContentType("application/json")
                .withBody(new FileReader("target/test-classes/services/scaleway-keys.json"));

        SigningService service = getTestService();
        List<String> aliases = service.aliases();

        assertEquals("aliases", Arrays.asList("jsign-rsa-4096", "jsign-ec-p384"), aliases);
    }

    @Test
    public void testGetAliasesWithError() {
        onRequest()
                .havingMethodEqualTo("GET")
                .havingPathEqualTo(KEYS_PATH)
                .respond()
                .withStatus(401)
                .withContentType("application/json")
                .withBody("{\"message\":\"authentication is denied\",\"method\":\"api_key\",\"reason\":\"not_found\",\"type\":\"denied_authentication\"}");

        SigningService service = getTestService();

        Exception e = assertThrows(KeyStoreException.class, service::aliases);
        assertEquals("message", "Unable to retrieve the Scaleway keys", e.getMessage());
        assertEquals("cause", "authentication is denied", e.getCause().getMessage());
    }

    @Test
    public void testGetCertificateChain() throws Exception {
        SigningService service = getTestService();
        Certificate[] chain = service.getCertificateChain("key1");
        assertNotNull("chain", chain);
        assertEquals("number of certificates", 3, chain.length);
    }

    private void mockKey() throws Exception {
        onRequest()
                .havingMethodEqualTo("GET")
                .havingPathEqualTo(KEYS_PATH + "/" + KEY_ID)
                .havingHeaderEqualTo("X-Auth-Token", "secret")
                .respond()
                .withStatus(200)
                .withContentType("application/json")
                .withBody(new FileReader("target/test-classes/services/scaleway-key.json"));
    }

    @Test
    public void testGetPrivateKeyById() throws Exception {
        mockKey();

        SigningService service = getTestService();

        SigningServicePrivateKey key = service.getPrivateKey(KEY_ID, null);
        assertNotNull("key", key);
        assertEquals("id", KEY_ID, key.getId());
        assertEquals("algorithm", "RSA", key.getAlgorithm());
    }

    @Test
    public void testGetPrivateKeyWithUnknownId() {
        onRequest()
                .havingMethodEqualTo("GET")
                .havingPathEqualTo(KEYS_PATH + "/" + KEY_ID)
                .respond()
                .withStatus(404)
                .withContentType("application/json")
                .withBody("{\"message\":\"resource is not found\",\"resource\":\"key\",\"resource_id\":\"" + KEY_ID + "\",\"type\":\"not_found\"}");

        SigningService service = getTestService();

        Exception e = assertThrows(UnrecoverableKeyException.class, () -> service.getPrivateKey(KEY_ID, null));
        assertEquals("message", "Unable to fetch the Scaleway key '" + KEY_ID + "'", e.getMessage());
        assertEquals("cause", "resource is not found: key " + KEY_ID, e.getCause().getMessage());
    }

    @Test
    public void testGetPrivateKeyWithEncryptionKey() {
        onRequest()
                .havingMethodEqualTo("GET")
                .havingPathEqualTo(KEYS_PATH + "/" + KEY_ID)
                .respond()
                .withStatus(200)
                .withContentType("application/json")
                .withBody("{\"id\":\"" + KEY_ID + "\",\"name\":\"jsign-aes\",\"usage\":{\"symmetric_encryption\":\"aes_256_gcm\"},\"state\":\"enabled\"}");

        SigningService service = getTestService();

        Exception e = assertThrows(UnrecoverableKeyException.class, () -> service.getPrivateKey(KEY_ID, null));
        assertEquals("message", "The Scaleway key '" + KEY_ID + "' isn't a signing key", e.getMessage());
    }

    @Test
    public void testGetPrivateKeyByName() throws Exception {
        onRequest()
                .havingMethodEqualTo("GET")
                .havingPathEqualTo(KEYS_PATH)
                .havingQueryStringEqualTo("scheduled_for_deletion=false&usage=asymmetric_signing&page_size=100&name=jsign-rsa-4096")
                .respond()
                .withStatus(200)
                .withContentType("application/json")
                .withBody(new FileReader("target/test-classes/services/scaleway-keys-by-name.json"));

        SigningService service = getTestService();

        SigningServicePrivateKey key = service.getPrivateKey("jsign-rsa-4096", null);
        assertNotNull("key", key);
        assertEquals("id", KEY_ID, key.getId());
        assertEquals("algorithm", "RSA", key.getAlgorithm());
    }

    @Test
    public void testGetPrivateKeyWithECKey() throws Exception {
        onRequest()
                .havingMethodEqualTo("GET")
                .havingPathEqualTo(KEYS_PATH + "/" + KEY_ID)
                .respond()
                .withStatus(200)
                .withContentType("application/json")
                .withBody("{\"id\":\"" + KEY_ID + "\",\"name\":\"jsign-ec-p384\",\"usage\":{\"asymmetric_signing\":\"ec_p384_sha384\"},\"state\":\"enabled\"}");

        SigningService service = getTestService();

        SigningServicePrivateKey key = service.getPrivateKey(KEY_ID, null);
        assertNotNull("key", key);
        assertEquals("id", KEY_ID, key.getId());
        assertEquals("algorithm", "EC", key.getAlgorithm());
    }

    @Test
    public void testGetPrivateKeyWithUnknownName() {
        onRequest()
                .havingMethodEqualTo("GET")
                .havingPathEqualTo(KEYS_PATH)
                .havingParameterEqualTo("name", "unknown")
                .respond()
                .withStatus(200)
                .withContentType("application/json")
                .withBody("{\"keys\":[],\"total_count\":0}");

        SigningService service = getTestService();

        Exception e = assertThrows(UnrecoverableKeyException.class, () -> service.getPrivateKey("unknown", null));
        assertEquals("message", "Scaleway key 'unknown' not found", e.getMessage());
    }

    @Test
    public void testGetPrivateKeyWithError() {
        onRequest()
                .havingMethodEqualTo("GET")
                .havingPathEqualTo(KEYS_PATH)
                .respond()
                .withStatus(401)
                .withContentType("application/json")
                .withBody("{\"message\":\"authentication is denied\",\"method\":\"api_key\",\"reason\":\"not_found\",\"type\":\"denied_authentication\"}");

        SigningService service = getTestService();

        Exception e = assertThrows(UnrecoverableKeyException.class, () -> service.getPrivateKey("jsign-rsa-4096", null));
        assertEquals("message", "Unable to fetch the Scaleway key 'jsign-rsa-4096'", e.getMessage());
        assertEquals("cause", "authentication is denied", e.getCause().getMessage());
    }

    @Test
    public void testGetPrivateKeyWithUnsupportedAlgorithm() {
        for (String algorithm : new String[] { "rsa_pss_4096_sha256", "ml_dsa_65" }) {
            onRequest()
                    .havingMethodEqualTo("GET")
                    .havingPathEqualTo(KEYS_PATH + "/" + KEY_ID)
                    .respond()
                    .withStatus(200)
                    .withContentType("application/json")
                    .withBody("{\"id\":\"" + KEY_ID + "\",\"name\":\"jsign\",\"usage\":{\"asymmetric_signing\":\"" + algorithm + "\"},\"state\":\"enabled\"}");

            SigningService service = getTestService();

            Exception e = assertThrows(UnrecoverableKeyException.class, () -> service.getPrivateKey(KEY_ID, null));
            assertEquals("message", "The Scaleway key '" + KEY_ID + "' uses an unsupported algorithm (" + algorithm + ")", e.getMessage());

            resetJadler();
        }
    }

    @Test
    public void testSign() throws Exception {
        mockKey();
        onRequest()
                .havingMethodEqualTo("POST")
                .havingPathEqualTo(KEYS_PATH + "/" + KEY_ID + "/sign")
                .havingHeaderEqualTo("X-Auth-Token", "secret")
                .havingBodyEqualTo("{\"digest\":\"fem0yUJk3I8I1PkdxJm+edyxr8orwM/xl5RBgTc0lbQ=\"}")
                .respond()
                .withStatus(200)
                .withContentType("application/json")
                .withBody(new FileReader("target/test-classes/services/scaleway-sign.json"));

        SigningService service = getTestService();
        SigningServicePrivateKey privateKey = service.getPrivateKey(KEY_ID, null);
        String signature = Base64.getEncoder().encodeToString(service.sign(privateKey, "SHA256withRSA", "Hello Scaleway".getBytes()));
        assertThat("signature", signature, startsWith("ZhTcPGIiVUTZ8GNeCCjoR7DuMQJbU20pIOm1A1xAt3a5VyExO6OKSdo5"));
    }

    @Test
    public void testSignWithInvalidDigest() throws Exception {
        mockKey();

        SigningService service = getTestService();
        SigningServicePrivateKey privateKey = service.getPrivateKey(KEY_ID, null);

        Exception e = assertThrows(GeneralSecurityException.class, () -> service.sign(privateKey, "SHA384withRSA", "Hello Scaleway".getBytes()));
        assertEquals("message", "The digest algorithm SHA-384 isn't supported by the Scaleway key '" + KEY_ID + "' (rsa_pkcs1_4096_sha256)", e.getMessage());

        // the signature isn't requested
        verifyThatRequest().havingMethodEqualTo("POST").receivedNever();
    }

    @Test
    public void testSignWithDisabledKey() throws Exception {
        mockKey();
        onRequest()
                .havingMethodEqualTo("POST")
                .havingPathEqualTo(KEYS_PATH + "/" + KEY_ID + "/sign")
                .respond()
                .withStatus(412)
                .withContentType("application/json")
                .withBody("{\"help_message\":\"current key state does not allow signing messages\",\"message\":\"precondition is not respected\",\"precondition\":\"resource_not_usable\",\"type\":\"precondition_failed\"}");

        SigningService service = getTestService();
        SigningServicePrivateKey privateKey = service.getPrivateKey(KEY_ID, null);

        Exception e = assertThrows(GeneralSecurityException.class, () -> service.sign(privateKey, "SHA256withRSA", "Hello Scaleway".getBytes()));
        assertEquals("message", "Signing operation failed with the Scaleway key '" + KEY_ID + "'", e.getMessage());
        assertEquals("cause", "precondition is not respected: current key state does not allow signing messages", e.getCause().getMessage());
    }

    @Test
    public void testSignWithError() throws Exception {
        mockKey();
        onRequest()
                .havingMethodEqualTo("POST")
                .havingPathEqualTo(KEYS_PATH + "/" + KEY_ID + "/sign")
                .respond()
                .withStatus(404)
                .withContentType("application/json")
                .withBody("{\"message\":\"resource is not found\",\"resource\":\"key\",\"resource_id\":\"" + KEY_ID + "\",\"type\":\"not_found\"}");

        SigningService service = getTestService();
        SigningServicePrivateKey privateKey = service.getPrivateKey(KEY_ID, null);

        Exception e = assertThrows(GeneralSecurityException.class, () -> service.sign(privateKey, "SHA256withRSA", "Hello Scaleway".getBytes()));
        assertEquals("message", "Signing operation failed with the Scaleway key '" + KEY_ID + "'", e.getMessage());
        assertEquals("cause", "resource is not found: key " + KEY_ID, e.getCause().getMessage());
    }
}
