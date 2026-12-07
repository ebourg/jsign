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
import java.io.FileInputStream;
import java.io.IOException;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.KeyStoreException;
import java.security.MessageDigest;
import java.security.Signature;
import java.security.UnrecoverableKeyException;
import java.security.cert.Certificate;
import java.security.cert.CertificateFactory;
import java.util.Arrays;
import java.util.Collections;

import org.apache.commons.io.FileUtils;
import org.bouncycastle.util.encoders.Hex;
import org.junit.After;
import org.junit.Before;
import org.junit.Test;

import static net.jadler.Jadler.*;
import static org.hamcrest.Matchers.*;
import static org.junit.Assert.*;

public class CertumCloudSigningServiceTest {

    /** The card number */
    private static final String CARD = "1234567890123456";

    /** The fingerprint of the valid certificate on the card */
    private static final String ALIAS = "48cfde778040655277100b1a1f323ba42d68d61d";

    /** The fingerprint of the expired certificate on the card, with the same name as the valid one */
    private static final String EXPIRED_ALIAS = "4eafd85b4a75ff957f294adc428abd3c46ef3c68";

    /** The common name of the certificates on the card */
    private static final String COMMON_NAME = "Jsign Code Signing Test Certificate 2024 (RSA)";

    /** Directory caching the access tokens, different for each test */
    private File cacheDirectory;

    @Before
    public void setUp() {
        initJadler().withDefaultResponseStatus(404);

        cacheDirectory = new File("target/test-cache/certumcloud-" + System.nanoTime());
    }

    @After
    public void tearDown() throws IOException {
        closeJadler();

        FileUtils.deleteDirectory(cacheDirectory);
    }

    private CertumCloudCredentials getTestCredentials() {
        CertumCloudCredentials credentials = new CertumCloudCredentials("ebourg@apache.org", "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZA", cacheDirectory);
        credentials.setEndpoint("http://localhost:" + port());
        return credentials;
    }

    private SigningService getTestService() {
        return getTestService(CARD);
    }

    private SigningService getTestService(String card) {
        return new CertumCloudSigningService("http://localhost:" + port(), card, getTestCredentials(), null);
    }

    private String load(String name) throws IOException {
        return FileUtils.readFileToString(new File("target/test-classes/services/" + name), StandardCharsets.UTF_8);
    }

    private Certificate[] loadCertificateChain(File file) throws Exception {
        try (FileInputStream in = new FileInputStream(file)) {
            CertificateFactory certificateFactory = CertificateFactory.getInstance("X.509");
            return certificateFactory.generateCertificates(in).toArray(new Certificate[0]);
        }
    }

    private void mockLogin() throws IOException {
        onRequest()
                .havingMethodEqualTo("POST")
                .havingPathEqualTo("/idp/oauth2.0/accessToken")
                .havingParameterEqualTo("grant_type", "password")
                .havingParameterEqualTo("username", URLEncoder.encode("ebourg@apache.org", "UTF-8")) // the form parameters aren't decoded by Jadler
                .havingParameter("client_id")
                .havingParameter("password")
                .respond()
                .withStatus(200)
                .withContentType("application/json;charset=UTF-8")
                .withBody(load("certumcloud-login.json"));
    }

    private void mockCards() throws IOException {
        mockCards(load("certumcloud-cards.json"));
    }

    private void mockCards(String cards) {
        onRequest()
                .havingMethodEqualTo("GET")
                .havingPathEqualTo("/scs2/cards")
                .havingQueryStringEqualTo("historical=false")
                .havingHeaderEqualTo("Authorization", "Bearer <access_token>")
                .respond()
                .withStatus(200)
                .withContentType("application/json")
                .withBody(cards);
    }

    private void mockCertificates() throws IOException {
        mockCertificates(load("certumcloud-certificates.json"));
    }

    private void mockCertificates(String certificates) {
        onRequest()
                .havingMethodEqualTo("GET")
                .havingPathEqualTo("/scs2/cards/" + CARD + "/certificates")
                .havingQueryStringEqualTo("extended=true")
                .havingHeaderEqualTo("Authorization", "Bearer <access_token>")
                .respond()
                .withStatus(200)
                .withContentType("application/json")
                .withBody(certificates);
    }

    private void mockSignature() throws IOException {
        onRequest()
                .havingMethodEqualTo("POST")
                .havingPathEqualTo("/scs-sign/card/" + CARD + "/sign")
                .havingHeaderEqualTo("Authorization", "Bearer <access_token>")
                .respond()
                .withStatus(200)
                .withContentType("application/json")
                .withBody(load("certumcloud-sign.json"));
    }

    private String getFingerprint(Certificate certificate) throws Exception {
        return Hex.toHexString(MessageDigest.getInstance("SHA-1").digest(certificate.getEncoded()));
    }

    @Test
    public void testGetCards() throws Exception {
        mockLogin();
        mockCards();

        CertumCloudSigningService service = (CertumCloudSigningService) getTestService(null);

        assertEquals("cards", Collections.singletonList(CARD), service.getCards());
    }

    @Test
    public void testGetCardsWithInactiveCard() throws Exception {
        mockLogin();
        mockCards(load("certumcloud-cards.json").replace("ACTIVE", "BLOCKED"));

        CertumCloudSigningService service = (CertumCloudSigningService) getTestService(null);

        assertEquals("cards", Collections.emptyList(), service.getCards());
    }

    @Test
    public void testGetCardsWithInvalidToken() throws Exception {
        mockLogin();
        // response received when the token is rejected (no body)
        onRequest()
                .havingMethodEqualTo("GET")
                .havingPathEqualTo("/scs2/cards")
                .respond()
                .withStatus(401);

        CertumCloudSigningService service = (CertumCloudSigningService) getTestService(null);

        Exception e = assertThrows(KeyStoreException.class, service::getCards);
        assertEquals("message", "Unable to retrieve the Certum cloud cards", e.getMessage());
        assertTrue("cause: " + e.getCause().getMessage(), e.getCause().getMessage().startsWith("HTTP Error 401"));
    }

    @Test
    public void testGetAliases() throws Exception {
        mockLogin();
        mockCertificates();

        SigningService service = getTestService();

        // the expired certificate isn't listed
        assertEquals("aliases", Collections.singletonList(ALIAS), service.aliases());

        // the cards aren't listed when the card number is specified
        verifyThatRequest().havingPathEqualTo("/scs2/cards").receivedNever();
    }

    @Test
    public void testGetAliasesWithoutCardNumber() throws Exception {
        mockLogin();
        mockCards();
        mockCertificates();

        SigningService service = getTestService(null);

        assertEquals("aliases", Collections.singletonList(ALIAS), service.aliases());
    }

    @Test
    public void testGetAliasesWithSeveralCards() throws Exception {
        mockLogin();
        String card = load("certumcloud-cards.json").trim();
        card = card.substring(1, card.length() - 1);
        mockCards("[" + card + "," + card.replace(CARD, "6543210987654321") + "]");

        SigningService service = getTestService(null);

        Exception e = assertThrows(KeyStoreException.class, service::aliases);
        assertEquals("message", "Several Certum cloud cards are available, the card number must be specified (" + CARD + ", 6543210987654321)", e.getMessage());
    }

    @Test
    public void testGetAliasesWithoutCard() throws Exception {
        mockLogin();
        mockCards("[]");

        SigningService service = getTestService(null);

        Exception e = assertThrows(KeyStoreException.class, service::aliases);
        assertEquals("message", "No Certum cloud card found", e.getMessage());
    }

    @Test
    public void testGetAliasesWithAuthenticationError() throws Exception {
        onRequest()
                .havingMethodEqualTo("POST")
                .havingPathEqualTo("/idp/oauth2.0/accessToken")
                .respond()
                .withStatus(401)
                .withContentType("application/json;charset=UTF-8")
                .withBody(load("certumcloud-login-error.json"));

        // the default endpoint of the service isn't reached since the authentication fails
        SigningService service = new CertumCloudSigningService(CARD, getTestCredentials());

        Exception e = assertThrows(RuntimeException.class, service::aliases);
        assertEquals("message", "Unable to get the Certum access token", e.getMessage());
        assertEquals("cause", "Certum authentication failed, the credentials are invalid or the one-time password has already been used", e.getCause().getMessage());
    }

    @Test
    public void testGetAliasesWithUnknownCard() throws Exception {
        mockLogin();
        onRequest()
                .havingMethodEqualTo("GET")
                .havingPathEqualTo("/scs2/cards/" + CARD + "/certificates")
                .respond()
                .withStatus(404)
                .withContentType("application/json")
                .withBody(load("certumcloud-certificates-error.json"));

        SigningService service = getTestService();

        Exception e = assertThrows(KeyStoreException.class, service::aliases);
        assertEquals("message", "Unable to retrieve the certificates of the Certum cloud card '" + CARD + "'", e.getMessage());
        assertEquals("cause", "card.not.found cardno: " + CARD, e.getCause().getMessage());
    }

    @Test
    public void testGetCertificateChain() throws Exception {
        mockLogin();
        mockCertificates();

        SigningService service = getTestService();

        Certificate[] chain = service.getCertificateChain(ALIAS);
        assertNotNull("chain", chain);
        assertEquals("number of certificates", 1, chain.length);
        assertEquals("fingerprint", ALIAS, getFingerprint(chain[0]));

        // the alias is case-insensitive
        assertEquals("fingerprint", ALIAS, getFingerprint(service.getCertificateChain(ALIAS.toUpperCase())[0]));
    }

    @Test
    public void testGetCertificateChainWithPartialFingerprint() throws Exception {
        mockLogin();
        mockCertificates();

        SigningService service = getTestService();

        assertEquals("fingerprint", ALIAS, getFingerprint(service.getCertificateChain("48cfde77")[0]));
        assertEquals("fingerprint", ALIAS, getFingerprint(service.getCertificateChain("48CF")[0]));
        assertEquals("fingerprint", ALIAS, getFingerprint(service.getCertificateChain("4")[0]));

        // the expired certificate is ignored
        assertNull("chain", service.getCertificateChain("4e"));
    }

    @Test
    public void testGetCertificateChainWithAmbiguousFingerprint() throws Exception {
        mockLogin();
        mockCertificates(load("certumcloud-certificates.json").replace("\"EXPIRED\"", "\"VALID\""));

        SigningService service = getTestService();

        Exception e = assertThrows(KeyStoreException.class, () -> service.getCertificateChain("4"));
        assertEquals("message", "Several certificates match the fingerprint '4' on the Certum cloud card '" + CARD + "' (" + EXPIRED_ALIAS + ", " + ALIAS + ")", e.getMessage());
    }

    @Test
    public void testGetCertificateChainOfExpiredCertificate() throws Exception {
        mockLogin();
        mockCertificates();

        SigningService service = getTestService();

        // the expired certificate is neither listed nor accessible by its fingerprint
        assertFalse("expired certificate listed", service.aliases().contains(EXPIRED_ALIAS));
        assertNull("chain", service.getCertificateChain(EXPIRED_ALIAS));
    }

    @Test
    public void testGetCertificateChainWithCommonName() throws Exception {
        mockLogin();
        mockCertificates();

        SigningService service = getTestService();

        // the expired certificate with the same name comes first on the card and is ignored
        assertEquals("fingerprint", ALIAS, getFingerprint(service.getCertificateChain(COMMON_NAME)[0]));
        assertEquals("fingerprint", ALIAS, getFingerprint(service.getCertificateChain(COMMON_NAME.toUpperCase())[0]));
    }

    @Test
    public void testGetCertificateChainWithCommonNameOfSeveralValidCertificates() throws Exception {
        mockLogin();
        mockCertificates(load("certumcloud-certificates.json").replace("\"EXPIRED\"", "\"VALID\""));

        SigningService service = getTestService();

        // the first certificate is selected
        assertEquals("aliases", Arrays.asList(EXPIRED_ALIAS, ALIAS), service.aliases());
        assertEquals("fingerprint", EXPIRED_ALIAS, getFingerprint(service.getCertificateChain(COMMON_NAME)[0]));
    }

    @Test
    public void testGetCertificateChainWithCommonNameOfInvalidCertificates() throws Exception {
        mockLogin();
        mockCertificates(load("certumcloud-certificates.json").replace("\"VALID\"", "\"REVOKED\""));

        SigningService service = getTestService();

        assertEquals("aliases", Collections.emptyList(), service.aliases());
        assertNull("chain", service.getCertificateChain(COMMON_NAME));
    }

    @Test
    public void testGetCertificateChainWithInvalidAlias() throws Exception {
        mockLogin();
        mockCertificates();

        SigningService service = getTestService();

        assertNull("chain", service.getCertificateChain("ffff"));
        assertNull("chain", service.getCertificateChain("Unknown"));
        assertNull("chain", service.getCertificateChain(""));
    }

    @Test
    public void testGetPrivateKey() throws Exception {
        mockLogin();
        mockCertificates();

        SigningService service = getTestService();

        SigningServicePrivateKey key = service.getPrivateKey(ALIAS, null);
        assertNotNull("null key", key);
        assertEquals("id", ALIAS, key.getId());
        assertEquals("algorithm", "RSA", key.getAlgorithm());
    }

    @Test
    public void testGetPrivateKeyWithInvalidAlias() throws Exception {
        mockLogin();
        mockCertificates();

        SigningService service = getTestService();

        Exception e = assertThrows(UnrecoverableKeyException.class, () -> service.getPrivateKey("ffff", null));
        assertEquals("message", "No certificate found under the alias 'ffff' on the Certum cloud card '" + CARD + "'", e.getMessage());
    }

    @Test
    public void testGetPrivateKeyWithError() throws Exception {
        mockLogin();

        SigningService service = getTestService();

        Exception e = assertThrows(UnrecoverableKeyException.class, () -> service.getPrivateKey(ALIAS, null));
        assertEquals("message", "Unable to fetch the key of the Certum certificate '" + ALIAS + "'", e.getMessage());
    }

    @Test
    public void testSign() throws Exception {
        mockLogin();
        mockCertificates();
        mockSignature();

        SigningService service = getTestService();
        SigningServicePrivateKey key = service.getPrivateKey(ALIAS, null);
        byte[] data = "Hello SimplySign".getBytes(StandardCharsets.UTF_8);
        byte[] signature = service.sign(key, "SHA256withRSA", data);

        Signature verifier = Signature.getInstance("SHA256withRSA");
        verifier.initVerify(service.getCertificateChain(ALIAS)[0].getPublicKey());
        verifier.update(data);
        assertTrue("invalid signature", verifier.verify(signature));

        verifyThatRequest()
                .havingMethodEqualTo("POST")
                .havingPathEqualTo("/scs-sign/card/" + CARD + "/sign")
                .havingHeader("Content-Type", hasItem(startsWith("application/json")))
                .havingBody(startsWith("{\"keyAlgorithm\":\"RSA\",\"digestType\":\"SHA256\",\"digests\":[\"a64f34413baf01d1446f9634ea275fcb93ea825f5ddbd24b79de93dc969068d8\"],\"certificate\":\"LS0tLS1CRUdJTiBDRVJUSUZJQ0FURS0tLS0t"))
                .receivedOnce();

        // the requests: login, certificates, signature
        verifyThatRequest().receivedTimes(3);
    }

    @Test
    public void testSignWithCertificateProvided() throws Exception {
        mockLogin();
        mockSignature();

        Certificate[] chain = loadCertificateChain(new File("target/test-classes/keystores/jsign-test-certificate-full-chain.pem"));

        SigningService service = new CertumCloudSigningService("http://localhost:" + port(), CARD, getTestCredentials(), chain);

        // the certificate provided is found by its fingerprint and its name, as if it was fetched from the card
        assertEquals("aliases", Collections.singletonList(ALIAS), service.aliases());
        assertEquals("certificate", chain[0], service.getCertificateChain(ALIAS)[0]);
        assertEquals("certificate", chain[0], service.getCertificateChain("48cf")[0]);
        assertEquals("certificate", chain[0], service.getCertificateChain(COMMON_NAME)[0]);
        assertNull("chain", service.getCertificateChain("ffff"));

        SigningServicePrivateKey key = service.getPrivateKey(ALIAS, null);
        assertEquals("algorithm", "RSA", key.getAlgorithm());

        byte[] data = "Hello SimplySign".getBytes(StandardCharsets.UTF_8);
        byte[] signature = service.sign(key, "SHA256withRSA", data);

        Signature verifier = Signature.getInstance("SHA256withRSA");
        verifier.initVerify(chain[0].getPublicKey());
        verifier.update(data);
        assertTrue("invalid signature", verifier.verify(signature));

        // only two requests are sent: the authentication and the signature
        verifyThatRequest().receivedTimes(2);
        verifyThatRequest()
                .havingMethodEqualTo("POST")
                .havingPathEqualTo("/idp/oauth2.0/accessToken")
                .receivedOnce();
        verifyThatRequest()
                .havingMethodEqualTo("POST")
                .havingPathEqualTo("/scs-sign/card/" + CARD + "/sign")
                .havingBody(containsString(",\"certificate\":\"LS0tLS1CRUdJTiBDRVJUSUZJQ0FURS0tLS0t"))
                .receivedOnce();
    }

    @Test
    public void testSignWithCertificateProvidedWithoutCardNumber() throws Exception {
        mockLogin();
        mockCards();
        mockSignature();

        Certificate[] chain = loadCertificateChain(new File("target/test-classes/keystores/jsign-test-certificate-full-chain.pem"));

        SigningService service = new CertumCloudSigningService("http://localhost:" + port(), null, getTestCredentials(), chain);
        SigningServicePrivateKey key = service.getPrivateKey(ALIAS, null);
        assertNotNull("null signature", service.sign(key, "SHA256withRSA", "Hello SimplySign".getBytes(StandardCharsets.UTF_8)));

        // three requests are sent: the authentication, the cards and the signature
        verifyThatRequest().receivedTimes(3);
        verifyThatRequest().havingPathEqualTo("/scs2/cards").receivedOnce();
    }

    @Test
    public void testSignWithoutCardNumber() throws Exception {
        mockLogin();
        mockCards();
        mockCertificates();
        mockSignature();

        SigningService service = getTestService(null);
        SigningServicePrivateKey key = service.getPrivateKey(ALIAS, null);
        byte[] signature = service.sign(key, "SHA256withRSA", "Hello SimplySign".getBytes(StandardCharsets.UTF_8));
        assertNotNull("null signature", signature);

        // the cards are listed only once
        verifyThatRequest().havingPathEqualTo("/scs2/cards").receivedOnce();
    }

    @Test
    public void testSignWithUnsupportedAlgorithm() throws Exception {
        mockLogin();
        mockCertificates();

        SigningService service = getTestService();
        SigningServicePrivateKey key = service.getPrivateKey(ALIAS, null);

        for (String algorithm : Arrays.asList("SHA256withECDSA", "SHA256withRSA/PSS", "SHA256withRSAandMGF1")) {
            Exception e = assertThrows(GeneralSecurityException.class, () -> service.sign(key, algorithm, new byte[0]));
            assertEquals("message", "Unsupported signing algorithm for the Certum cloud service: " + algorithm, e.getMessage());
        }
    }

    @Test
    public void testSignWithUnknownCertificate() throws Exception {
        mockLogin();
        mockCertificates();
        // response received when the certificate sent isn't on the card
        onRequest()
                .havingMethodEqualTo("POST")
                .havingPathEqualTo("/scs-sign/card/" + CARD + "/sign")
                .respond()
                .withStatus(404)
                .withContentType("application/json")
                .withBody(load("certumcloud-sign-error.json"));

        SigningService service = getTestService();
        SigningServicePrivateKey key = service.getPrivateKey(ALIAS, null);

        Exception e = assertThrows(GeneralSecurityException.class, () -> service.sign(key, "SHA256withRSA", "Hello SimplySign".getBytes(StandardCharsets.UTF_8)));
        assertEquals("message", "Signing operation failed with the Certum certificate '" + ALIAS + "'", e.getMessage());
        assertEquals("cause", "certificate.not.found cardNo: " + CARD + ", serialNo: 200771455465246612780017629313875986341570443779", e.getCause().getMessage());
    }
}
