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
import java.security.InvalidAlgorithmParameterException;
import java.security.KeyStoreException;
import java.security.UnrecoverableKeyException;
import java.security.cert.Certificate;
import java.util.Arrays;
import java.util.Base64;
import java.util.List;

import org.bouncycastle.asn1.ASN1Integer;
import org.bouncycastle.asn1.ASN1Sequence;
import org.bouncycastle.util.BigIntegers;
import org.junit.After;
import org.junit.Before;
import org.junit.Test;

import net.jsign.CertificateChain;

import static net.jadler.Jadler.*;
import static org.hamcrest.CoreMatchers.*;
import static org.junit.Assert.*;

public class OVHCloudSigningServiceTest {

    private static final String DOMAIN = "3f6b1c8e-2d47-4a95-b0e3-7c5a9d124f68";

    private static final String RSA_KEY_ID = "a1d4e7b2-5c83-4f06-9e2a-6b8d0c3f5a71";

    private static final String EC_KEY_ID = "c7e2a9f4-1b36-4d58-8a0c-3e5f7b9d2c14";

    private static final String KEYS_PATH = "/api/" + DOMAIN + "/v1/servicekey";

    @Before
    public void setUp() {
        initJadler().withDefaultResponseStatus(404);
    }

    @After
    public void tearDown() {
        closeJadler();
    }

    private SigningService getTestService() {
        return new OVHCloudSigningService("http://localhost:" + port(), DOMAIN, new OVHCloudCredentials("token"), alias -> {
            try {
                return CertificateChain.load(new File("target/test-classes/keystores/jsign-test-certificate-full-chain.pem")).toArray();
            } catch (Exception e) {
                throw new RuntimeException("Failed to load the certificate", e);
            }
        });
    }

    private void mockKeys() throws Exception {
        onRequest()
                .havingMethodEqualTo("GET")
                .havingPathEqualTo(KEYS_PATH)
                .havingQueryStringEqualTo("state=active")
                .havingHeaderEqualTo("Authorization", "Bearer token")
                .respond()
                .withStatus(200)
                .withContentType("application/json")
                .withBody(new FileReader("target/test-classes/services/ovhcloud-keys.json"));
        onRequest()
                .havingMethodEqualTo("GET")
                .havingPathEqualTo(KEYS_PATH)
                .havingQueryStringEqualTo("state=active&continuation-token=bmV4dA")
                .respond()
                .withStatus(200)
                .withContentType("application/json")
                .withBody(new FileReader("target/test-classes/services/ovhcloud-keys-2.json"));
    }

    private void mockKey() throws Exception {
        onRequest()
                .havingMethodEqualTo("GET")
                .havingPathEqualTo(KEYS_PATH + "/" + RSA_KEY_ID)
                .havingHeaderEqualTo("Authorization", "Bearer token")
                .respond()
                .withStatus(200)
                .withContentType("application/json")
                .withBody(new FileReader("target/test-classes/services/ovhcloud-key.json"));
    }

    @Test
    public void testGetName() {
        assertEquals("name", "OVHCloud", getTestService().getName());
    }

    @Test
    public void testGetAliases() throws Exception {
        mockKeys();

        SigningService service = getTestService();
        List<String> aliases = service.aliases();

        // the encryption key is ignored, and the second page is fetched
        assertEquals("aliases", Arrays.asList("jsign-rsa-4096", "jsign-ec-p384"), aliases);
    }

    @Test
    public void testGetAliasesWithError() {
        onRequest()
                .havingMethodEqualTo("GET")
                .havingPathEqualTo(KEYS_PATH)
                .respond()
                .withStatus(404)
                .withContentType("application/json")
                .withBody("{\"error_code\":16994305,\"errors\":[\"Domain was not found or no actions have been granted for your identity on this domain.\"],\"request_id\":\"OKMS.2a5fd466-5a7f-42c6-8408-dbd06804be25\"}");

        SigningService service = getTestService();

        Exception e = assertThrows(KeyStoreException.class, service::aliases);
        assertEquals("message", "Unable to retrieve the OVHcloud keys", e.getMessage());
        assertEquals("cause", "Domain was not found or no actions have been granted for your identity on this domain.", e.getCause().getMessage());
    }

    @Test
    public void testGetAliasesWithServiceAccount() throws Exception {
        mockKeys();
        onRequest()
                .havingMethodEqualTo("POST")
                .havingPathEqualTo("/auth/oauth2/token")
                .respond()
                .withStatus(200)
                .withContentType("application/json")
                .withBody("{\"access_token\":\"token\",\"token_type\":\"Bearer\",\"expires_in\":3599,\"scope\":\"all\"}");

        OVHCloudCredentials credentials = new OVHCloudCredentials("EU.0123456789abcdef", "0123456789abcdef0123456789abcdef");
        credentials.setEndpoint("http://localhost:" + port());
        SigningService service = new OVHCloudSigningService("http://localhost:" + port(), DOMAIN, credentials, alias -> null);

        assertEquals("aliases", Arrays.asList("jsign-rsa-4096", "jsign-ec-p384"), service.aliases());

        // one authentication, and two pages of keys
        verifyThatRequest().havingPathEqualTo("/auth/oauth2/token").receivedOnce();
        verifyThatRequest().receivedTimes(3);
    }

    @Test
    public void testGetAliasesWithAuthenticationError() {
        onRequest()
                .havingMethodEqualTo("POST")
                .havingPathEqualTo("/auth/oauth2/token")
                .respond()
                .withStatus(403)
                .withContentType("application/json")
                .withBody("{\"error\":\"invalid_client\"}");

        OVHCloudCredentials credentials = new OVHCloudCredentials("EU.0123456789abcdef", "invalid");
        credentials.setEndpoint("http://localhost:" + port());
        SigningService service = new OVHCloudSigningService("http://localhost:" + port(), DOMAIN, credentials, alias -> null);

        Exception e = assertThrows(RuntimeException.class, service::aliases);
        assertEquals("message", "Unable to get the OVHcloud access token", e.getMessage());
        assertEquals("cause", "invalid_client", e.getCause().getMessage());
    }

    @Test
    public void testGetCertificateChain() throws Exception {
        SigningService service = getTestService();
        Certificate[] chain = service.getCertificateChain("key1");
        assertNotNull("chain", chain);
        assertEquals("number of certificates", 3, chain.length);
    }

    @Test
    public void testGetPrivateKeyById() throws Exception {
        mockKey();

        SigningService service = getTestService();

        SigningServicePrivateKey key = service.getPrivateKey(RSA_KEY_ID, null);
        assertNotNull("key", key);
        assertEquals("id", RSA_KEY_ID, key.getId());
        assertEquals("algorithm", "RSA", key.getAlgorithm());
    }

    @Test
    public void testGetPrivateKeyByName() throws Exception {
        mockKeys();

        SigningService service = getTestService();

        SigningServicePrivateKey key = service.getPrivateKey("jsign-ec-p384", null);
        assertNotNull("key", key);
        assertEquals("id", EC_KEY_ID, key.getId());
        assertEquals("algorithm", "EC", key.getAlgorithm());
    }

    @Test
    public void testGetPrivateKeyWithUnknownName() throws Exception {
        mockKeys();

        SigningService service = getTestService();

        Exception e = assertThrows(UnrecoverableKeyException.class, () -> service.getPrivateKey("unknown", null));
        assertEquals("message", "OVHcloud key 'unknown' not found", e.getMessage());
    }

    @Test
    public void testGetPrivateKeyWithUnknownId() {
        onRequest()
                .havingMethodEqualTo("GET")
                .havingPathEqualTo(KEYS_PATH + "/" + RSA_KEY_ID)
                .respond()
                .withStatus(404)
                .withContentType("application/json")
                .withBody("{\"error_code\":16994306,\"errors\":[\"Domain service key was not found.\"],\"request_id\":\"OKMS.c1c61538-b024-49ac-b0a7-2b9b691e2e71\"}");

        SigningService service = getTestService();

        Exception e = assertThrows(UnrecoverableKeyException.class, () -> service.getPrivateKey(RSA_KEY_ID, null));
        assertEquals("message", "Unable to fetch the OVHcloud key '" + RSA_KEY_ID + "'", e.getMessage());
        assertEquals("cause", "Domain service key was not found.", e.getCause().getMessage());
    }

    @Test
    public void testGetPrivateKeyWithEncryptionKey() {
        onRequest()
                .havingMethodEqualTo("GET")
                .havingPathEqualTo(KEYS_PATH + "/" + RSA_KEY_ID)
                .respond()
                .withStatus(200)
                .withContentType("application/json")
                .withBody("{\"id\":\"" + RSA_KEY_ID + "\",\"name\":\"jsign-aes-256\",\"type\":\"oct\",\"size\":256,\"operations\":[\"encrypt\",\"decrypt\"],\"protectionLevel\":\"SOFTWARE\"}");

        SigningService service = getTestService();

        Exception e = assertThrows(UnrecoverableKeyException.class, () -> service.getPrivateKey(RSA_KEY_ID, null));
        assertEquals("message", "The OVHcloud key '" + RSA_KEY_ID + "' isn't a signing key", e.getMessage());
    }

    @Test
    public void testSign() throws Exception {
        mockKey();
        onRequest()
                .havingMethodEqualTo("POST")
                .havingPathEqualTo(KEYS_PATH + "/" + RSA_KEY_ID + "/sign")
                .havingHeaderEqualTo("Authorization", "Bearer token")
                .havingBodyEqualTo("{\"message\":\"sBnDODJWwnw5y/9i77akP3EhwlOuMfqm33Owt6nOF5k=\",\"alg\":\"RS256\",\"isdigest\":true}")
                .respond()
                .withStatus(200)
                .withContentType("application/json")
                .withBody(new FileReader("target/test-classes/services/ovhcloud-sign.json"));

        SigningService service = getTestService();
        SigningServicePrivateKey privateKey = service.getPrivateKey(RSA_KEY_ID, null);
        String signature = Base64.getEncoder().encodeToString(service.sign(privateKey, "SHA256withRSA", "Hello OVHcloud".getBytes()));
        assertThat("signature", signature, startsWith("XmejYgqq2MoZJhvrmcF4etB81WBgGGmenOp2K8snF54z7021GRtlK3KZGKmo"));
    }

    @Test
    public void testSignWithECKey() throws Exception {
        mockKeys();
        onRequest()
                .havingMethodEqualTo("POST")
                .havingPathEqualTo(KEYS_PATH + "/" + EC_KEY_ID + "/sign")
                .havingBodyEqualTo("{\"message\":\"cKTOrZMnBkvtrStSsG2U6/MpfvlHpX4sTGM+yv1IiseEY6KgoBEs/RlQr+CmseO7\",\"alg\":\"ES384\",\"isdigest\":true}")
                .respond()
                .withStatus(200)
                .withContentType("application/json")
                .withBody(new FileReader("target/test-classes/services/ovhcloud-sign-ec.json"));

        SigningService service = getTestService();
        SigningServicePrivateKey privateKey = service.getPrivateKey("jsign-ec-p384", null);
        byte[] signature = service.sign(privateKey, "SHA384withECDSA", "Hello OVHcloud".getBytes());

        // the two integers returned by the service are wrapped into an ASN.1 sequence
        ASN1Sequence sequence = ASN1Sequence.getInstance(signature);
        assertEquals("number of integers", 2, sequence.size());
        byte[] r = BigIntegers.asUnsignedByteArray(48, ASN1Integer.getInstance(sequence.getObjectAt(0)).getValue());
        byte[] s = BigIntegers.asUnsignedByteArray(48, ASN1Integer.getInstance(sequence.getObjectAt(1)).getValue());
        assertEquals("r", "Z5fW7799nIGksLCrvBYZ2AO1aY2nszfVe5NOqVFY4SDaZorQNJRNY2KS9EVu2wcl", Base64.getEncoder().encodeToString(r));
        assertEquals("s", "ogzMjSgVW5bWOPg5/EUvrVZmDeNMD8BCyWwgHXmhhBF+UWmNIslz88qAamVftHW7", Base64.getEncoder().encodeToString(s));
    }

    @Test
    public void testSignWithUnsupportedAlgorithm() throws Exception {
        mockKey();

        SigningService service = getTestService();
        SigningServicePrivateKey privateKey = service.getPrivateKey(RSA_KEY_ID, null);

        Exception e = assertThrows(InvalidAlgorithmParameterException.class, () -> service.sign(privateKey, "SHA1withRSA", "Hello OVHcloud".getBytes()));
        assertEquals("message", "Unsupported signing algorithm: SHA1withRSA", e.getMessage());
    }

    @Test
    public void testSignWithError() throws Exception {
        mockKey();
        onRequest()
                .havingMethodEqualTo("POST")
                .havingPathEqualTo(KEYS_PATH + "/" + RSA_KEY_ID + "/sign")
                .respond()
                .withStatus(400)
                .withContentType("application/json")
                .withBody("{\"error_code\":17072136,\"errors\":[\"Unsupported signature parameters.\"],\"request_id\":\"OKMS.29b8fb91-ba45-4da7-a8aa-f4f94d7e9638\"}");

        SigningService service = getTestService();
        SigningServicePrivateKey privateKey = service.getPrivateKey(RSA_KEY_ID, null);

        Exception e = assertThrows(GeneralSecurityException.class, () -> service.sign(privateKey, "SHA256withECDSA", "Hello OVHcloud".getBytes()));
        assertEquals("message", "Signing operation failed with the OVHcloud key '" + RSA_KEY_ID + "'", e.getMessage());
        assertEquals("cause", "Unsupported signature parameters.", e.getCause().getMessage());
    }
}
