/*
 * Copyright 2024 Emmanuel Bourg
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

import java.io.FileReader;
import java.security.GeneralSecurityException;
import java.security.KeyStoreException;
import java.security.cert.Certificate;
import java.security.cert.X509Certificate;
import java.util.Collections;
import java.util.List;

import org.junit.After;
import org.junit.Before;
import org.junit.Test;

import static net.jadler.Jadler.*;
import static org.junit.Assert.*;

public class AzureTrustedSigningServiceTest {

    @Before
    public void setUp() {
        initJadler().withDefaultResponseStatus(404);
    }

    @After
    public void tearDown() {
        closeJadler();
    }

    @Test
    public void testGetAliases() throws Exception {
        SigningService service = new AzureTrustedSigningService("http://localhost:" + port(), "token");
        List<String> aliases = service.aliases();

        assertEquals("aliases", Collections.emptyList(), aliases);
    }

    @Test
    public void testGetCertificateChain() throws Exception {
        onRequest()
                .havingMethodEqualTo("POST")
                .havingPathEqualTo("/codesigningaccounts/MyAccount/certificateprofiles/MyProfile:sign")
                .havingQueryStringEqualTo("api-version=2024-06-15")
                .respond()
                .withStatus(202)
                .withBody("{\"id\":\"1f234bd9-16cf-4283-9ee6-a460d31207bb\",\"status\":\"InProgress\",\"result\":{\"operationId\":\"1f234bd9-16cf-4283-9ee6-a460d31207bb\",\"status\":\"InProgress\",\"signature\":null,\"signingCertificate\":null,\"counterSignature\":null},\"errorResponse\":null}");
        onRequest()
                .havingMethodEqualTo("GET")
                .havingPathEqualTo("/codesigningaccounts/MyAccount/certificateprofiles/MyProfile/sign/1f234bd9-16cf-4283-9ee6-a460d31207bb")
                .havingQueryStringEqualTo("api-version=2024-06-15")
                .respond()
                .withStatus(200)
                .withBody("{\"id\":\"1f234bd9-16cf-4283-9ee6-a460d31207bb\",\"status\":\"InProgress\",\"result\":{\"operationId\":\"1f234bd9-16cf-4283-9ee6-a460d31207bb\",\"status\":\"InProgress\",\"signature\":null,\"signingCertificate\":null,\"counterSignature\":null},\"errorResponse\":null}")
                .thenRespond()
                .withStatus(200)
                .withBody("{\"id\":\"1f234bd9-16cf-4283-9ee6-a460d31207bb\",\"status\":\"InProgress\",\"result\":{\"operationId\":\"1f234bd9-16cf-4283-9ee6-a460d31207bb\",\"status\":\"InProgress\",\"signature\":null,\"signingCertificate\":null,\"counterSignature\":null},\"errorResponse\":null}")
                .thenRespond()
                .withStatus(200)
                .withBody(new FileReader("target/test-classes/services/trustedsigning-sign.json"));

        SigningService service = new AzureTrustedSigningService("http://localhost:" + port(), "token");
        Certificate[] chain = service.getCertificateChain("MyAccount/MyProfile");
        assertNotNull("null chain", chain);
        assertEquals("length", 4, chain.length);
        assertEquals("subject 1", "CN=Emmanuel Bourg, O=Emmanuel Bourg, L=Paris, ST=Ile de France, C=FR", ((X509Certificate) chain[0]).getSubjectDN().getName());
        assertEquals("subject 2", "CN=Microsoft ID Verified CS EOC CA 01, O=Microsoft Corporation, C=US", ((X509Certificate) chain[1]).getSubjectDN().getName());
        assertEquals("subject 3", "CN=Microsoft ID Verified Code Signing PCA 2021, O=Microsoft Corporation, C=US", ((X509Certificate) chain[2]).getSubjectDN().getName());
        assertEquals("subject 4", "CN=Microsoft Identity Verification Root Certificate Authority 2020, O=Microsoft Corporation, C=US", ((X509Certificate) chain[3]).getSubjectDN().getName());
    }

    @Test
    public void testGetCertificateChainCached() throws Exception {
        onRequest()
                .havingMethodEqualTo("POST")
                .havingPathEqualTo("/codesigningaccounts/MyAccount/certificateprofiles/MyProfile:sign")
                .havingQueryStringEqualTo("api-version=2024-06-15")
                .respond()
                .withStatus(202)
                .withBody("{\"id\":\"1f234bd9-16cf-4283-9ee6-a460d31207bb\",\"status\":\"InProgress\",\"result\":{\"operationId\":\"1f234bd9-16cf-4283-9ee6-a460d31207bb\",\"status\":\"InProgress\",\"signature\":null,\"signingCertificate\":null,\"counterSignature\":null},\"errorResponse\":null}");
        onRequest()
                .havingMethodEqualTo("GET")
                .havingPathEqualTo("/codesigningaccounts/MyAccount/certificateprofiles/MyProfile/sign/1f234bd9-16cf-4283-9ee6-a460d31207bb")
                .havingQueryStringEqualTo("api-version=2024-06-15")
                .respond()
                .withStatus(200)
                .withBody(new FileReader("target/test-classes/services/trustedsigning-sign.json"));

        SigningService service = new AzureTrustedSigningService("http://localhost:" + port(), "token");
        Certificate[] chain1 = service.getCertificateChain("MyAccount/MyProfile");
        Certificate[] chain2 = service.getCertificateChain("MyAccount/MyProfile");

        assertNotNull("null chain", chain1);
        assertSame("chain", chain1, chain2);
        verifyThatRequest().havingMethodEqualTo("POST").receivedOnce();
    }

    @Test
    public void testContainsAlias() throws Exception {
        onRequest()
                .havingMethodEqualTo("POST")
                .havingPathEqualTo("/codesigningaccounts/MyAccount/certificateprofiles/MyProfile:sign")
                .havingQueryStringEqualTo("api-version=2024-06-15")
                .respond()
                .withStatus(202)
                .withBody("{\"id\":\"1f234bd9-16cf-4283-9ee6-a460d31207bb\",\"status\":\"InProgress\",\"result\":{\"operationId\":\"1f234bd9-16cf-4283-9ee6-a460d31207bb\",\"status\":\"InProgress\",\"signature\":null,\"signingCertificate\":null,\"counterSignature\":null},\"errorResponse\":null}");
        onRequest()
                .havingMethodEqualTo("GET")
                .havingPathEqualTo("/codesigningaccounts/MyAccount/certificateprofiles/MyProfile/sign/1f234bd9-16cf-4283-9ee6-a460d31207bb")
                .havingQueryStringEqualTo("api-version=2024-06-15")
                .respond()
                .withStatus(200)
                .withBody(new FileReader("target/test-classes/services/trustedsigning-sign.json"));

        SigningService service = new AzureTrustedSigningService("http://localhost:" + port(), "token");

        assertTrue("alias not found", service.containsAlias("MyAccount/MyProfile"));
        assertNotNull("chain not cached", service.getCertificateChain("MyAccount/MyProfile"));
        verifyThatRequest().havingMethodEqualTo("POST").receivedOnce();
    }

    @Test
    public void testContainsAliasWithError() {
        onRequest()
                .havingMethodEqualTo("POST")
                .havingPathEqualTo("/codesigningaccounts/MyAccount/certificateprofiles/MyProfile:sign")
                .havingQueryStringEqualTo("api-version=2024-06-15")
                .respond()
                .withStatus(403);

        SigningService service = new AzureTrustedSigningService("http://localhost:" + port(), "token");

        Exception e = assertThrows(KeyStoreException.class, () -> service.containsAlias("MyAccount/MyProfile"));
        assertEquals("message", "Unable to retrieve the certificate chain 'MyAccount/MyProfile'", e.getMessage());
    }

    @Test
    public void testGetCertificateChainWithAuthentication() {
        onRequest()
                .havingMethodEqualTo("POST")
                .havingPathEqualTo("/tenant/oauth2/v2.0/token")
                .respond()
                .withStatus(200)
                .withContentType("application/json")
                .withBody("{\"token_type\":\"Bearer\",\"expires_in\":3599,\"access_token\":\"token\"}");
        onRequest()
                .havingMethodEqualTo("POST")
                .havingPathEqualTo("/codesigningaccounts/MyAccount/certificateprofiles/MyProfile:sign")
                .havingHeaderEqualTo("Authorization", "Bearer token")
                .respond()
                .withStatus(403);

        AzureCredentials credentials = new AzureCredentials("tenant", "client", "secret");
        credentials.setEndpoint("http://localhost:" + port());
        SigningService service = new AzureTrustedSigningService("http://localhost:" + port(), credentials);

        // the token is only fetched when the service is used
        verifyThatRequest().havingPathEqualTo("/tenant/oauth2/v2.0/token").receivedNever();

        Exception e = assertThrows(KeyStoreException.class, () -> service.getCertificateChain("MyAccount/MyProfile"));
        assertEquals("message", "Unable to retrieve the certificate chain 'MyAccount/MyProfile'", e.getMessage());

        verifyThatRequest().havingPathEqualTo("/tenant/oauth2/v2.0/token").receivedOnce();
    }

    @Test
    public void testGetCertificateChainWithAuthenticationError() {
        onRequest()
                .havingMethodEqualTo("POST")
                .havingPathEqualTo("/tenant/oauth2/v2.0/token")
                .respond()
                .withStatus(401)
                .withContentType("application/json")
                .withBody("{\"error\":\"invalid_client\",\"error_description\":\"AADSTS7000215: Invalid client secret provided.\"}");

        AzureCredentials credentials = new AzureCredentials("tenant", "client", "secret");
        credentials.setEndpoint("http://localhost:" + port());
        SigningService service = new AzureTrustedSigningService("http://localhost:" + port(), credentials);

        Exception e = assertThrows(KeyStoreException.class, () -> service.getCertificateChain("MyAccount/MyProfile"));
        assertEquals("message", "Unable to retrieve the certificate chain 'MyAccount/MyProfile'", e.getMessage());
        assertEquals("cause", "invalid_client: AADSTS7000215: Invalid client secret provided.", e.getCause().getCause().getMessage());
    }

    @Test
    public void testGetCertificateChainWithError() {
        onRequest()
                .havingMethodEqualTo("POST")
                .havingPathEqualTo("/codesigningaccounts/MyAccount/certificateprofiles/MyProfile:sign")
                .havingQueryStringEqualTo("api-version=2024-06-15")
                .respond()
                .withStatus(403);

        SigningService service = new AzureTrustedSigningService("http://localhost:" + port(), "token");

        Exception e = assertThrows(KeyStoreException.class, () -> service.getCertificateChain("MyAccount/MyProfile"));
        assertEquals("message", "Unable to retrieve the certificate chain 'MyAccount/MyProfile'", e.getMessage());
    }

    @Test
    public void testGetPrivateKey() throws Exception {
        SigningService service = new AzureTrustedSigningService("http://localhost:" + port(), "token");
        SigningServicePrivateKey privateKey = service.getPrivateKey("MyAccount/MyProfile", null);
        assertNotNull("null key", privateKey);
        assertEquals("id", "MyAccount/MyProfile", privateKey.getId());
        assertEquals("algorithm", "RSA", privateKey.getAlgorithm());
    }

    @Test
    public void testSign() throws Exception {
        onRequest()
                .havingMethodEqualTo("POST")
                .havingPathEqualTo("/codesigningaccounts/MyAccount/certificateprofiles/MyProfile:sign")
                .havingQueryStringEqualTo("api-version=2024-06-15")
                .respond()
                .withStatus(202)
                .withBody("{\"id\":\"1f234bd9-16cf-4283-9ee6-a460d31207bb\",\"status\":\"InProgress\",\"result\":{\"operationId\":\"1f234bd9-16cf-4283-9ee6-a460d31207bb\",\"status\":\"InProgress\",\"signature\":null,\"signingCertificate\":null,\"counterSignature\":null},\"errorResponse\":null}");
        onRequest()
                .havingMethodEqualTo("GET")
                .havingPathEqualTo("/codesigningaccounts/MyAccount/certificateprofiles/MyProfile/sign/1f234bd9-16cf-4283-9ee6-a460d31207bb")
                .havingQueryStringEqualTo("api-version=2024-06-15")
                .respond()
                .withStatus(200)
                .withBody("{\"id\":\"1f234bd9-16cf-4283-9ee6-a460d31207bb\",\"status\":\"InProgress\",\"result\":{\"operationId\":\"1f234bd9-16cf-4283-9ee6-a460d31207bb\",\"status\":\"InProgress\",\"signature\":null,\"signingCertificate\":null,\"counterSignature\":null},\"errorResponse\":null}")
                .thenRespond()
                .withStatus(200)
                .withBody("{\"id\":\"1f234bd9-16cf-4283-9ee6-a460d31207bb\",\"status\":\"InProgress\",\"result\":{\"operationId\":\"1f234bd9-16cf-4283-9ee6-a460d31207bb\",\"status\":\"InProgress\",\"signature\":null,\"signingCertificate\":null,\"counterSignature\":null},\"errorResponse\":null}")
                .thenRespond()
                .withStatus(200)
                .withBody(new FileReader("target/test-classes/services/trustedsigning-sign.json"));

        AzureTrustedSigningService service = new AzureTrustedSigningService("http://localhost:" + port(), "token");
        SigningServicePrivateKey privateKey = service.getPrivateKey("MyAccount/MyProfile", null);

        byte[] signature = service.sign(privateKey, "SHA256withRSA", "Hello".getBytes());

        assertNotNull("null signature", signature);
        assertEquals("length", 384, signature.length);
    }

    @Test
    public void testSignWithNotStartedAndRunningStatus() throws Exception {
        onRequest()
                .havingMethodEqualTo("POST")
                .havingPathEqualTo("/codesigningaccounts/MyAccount/certificateprofiles/MyProfile:sign")
                .havingQueryStringEqualTo("api-version=2024-06-15")
                .respond()
                .withStatus(202)
                .withBody("{\"id\":\"1f234bd9-16cf-4283-9ee6-a460d31207bb\",\"status\":\"NotStarted\"}");
        onRequest()
                .havingMethodEqualTo("GET")
                .havingPathEqualTo("/codesigningaccounts/MyAccount/certificateprofiles/MyProfile/sign/1f234bd9-16cf-4283-9ee6-a460d31207bb")
                .havingQueryStringEqualTo("api-version=2024-06-15")
                .respond()
                .withStatus(200)
                .withBody("{\"id\":\"1f234bd9-16cf-4283-9ee6-a460d31207bb\",\"status\":\"NotStarted\"}")
                .thenRespond()
                .withStatus(200)
                .withBody("{\"id\":\"1f234bd9-16cf-4283-9ee6-a460d31207bb\",\"status\":\"Running\"}")
                .thenRespond()
                .withStatus(200)
                .withBody(new FileReader("target/test-classes/services/trustedsigning-sign.json"));

        AzureTrustedSigningService service = new AzureTrustedSigningService("http://localhost:" + port(), "token");
        SigningServicePrivateKey privateKey = service.getPrivateKey("MyAccount/MyProfile", null);

        byte[] signature = service.sign(privateKey, "SHA256withRSA", "Hello".getBytes());

        assertNotNull("null signature", signature);
        assertEquals("length", 384, signature.length);
        verifyThatRequest().havingMethodEqualTo("GET").receivedTimes(3);
    }

    @Test
    public void testSignWithTimeout() throws Exception {
        onRequest()
                .havingMethodEqualTo("POST")
                .havingPathEqualTo("/codesigningaccounts/MyAccount/certificateprofiles/MyProfile:sign")
                .havingQueryStringEqualTo("api-version=2024-06-15")
                .respond()
                .withStatus(202)
                .withBody("{\"id\":\"1f234bd9-16cf-4283-9ee6-a460d31207bb\",\"status\":\"InProgress\",\"result\":{\"operationId\":\"1f234bd9-16cf-4283-9ee6-a460d31207bb\",\"status\":\"InProgress\",\"signature\":null,\"signingCertificate\":null,\"counterSignature\":null},\"errorResponse\":null}");
        onRequest()
                .havingMethodEqualTo("GET")
                .havingPathEqualTo("/codesigningaccounts/MyAccount/certificateprofiles/MyProfile/sign/1f234bd9-16cf-4283-9ee6-a460d31207bb")
                .havingQueryStringEqualTo("api-version=2024-06-15")
                .respond()
                .withStatus(200)
                .withBody("{\"id\":\"1f234bd9-16cf-4283-9ee6-a460d31207bb\",\"status\":\"InProgress\",\"result\":{\"operationId\":\"1f234bd9-16cf-4283-9ee6-a460d31207bb\",\"status\":\"InProgress\",\"signature\":null,\"signingCertificate\":null,\"counterSignature\":null},\"errorResponse\":null}");

        AzureTrustedSigningService service = new AzureTrustedSigningService("http://localhost:" + port(), "token");
        service.setTimeout(2);
        SigningServicePrivateKey privateKey = service.getPrivateKey("MyAccount/MyProfile", null);

        Exception e = assertThrows(GeneralSecurityException.class, () -> service.sign(privateKey, "SHA256withRSA", "Hello".getBytes()));
        assertEquals("message", "java.io.IOException: Signing operation 1f234bd9-16cf-4283-9ee6-a460d31207bb timed out", e.getMessage());
    }

    @Test
    public void testSignWithFailure() throws Exception {
        onRequest()
                .havingMethodEqualTo("POST")
                .havingPathEqualTo("/codesigningaccounts/MyAccount/certificateprofiles/MyProfile:sign")
                .havingQueryStringEqualTo("api-version=2024-06-15")
                .respond()
                .withStatus(202)
                .withBody("{\"id\":\"1f234bd9-16cf-4283-9ee6-a460d31207bb\",\"status\":\"InProgress\",\"result\":{\"operationId\":\"1f234bd9-16cf-4283-9ee6-a460d31207bb\",\"status\":\"InProgress\",\"signature\":null,\"signingCertificate\":null,\"counterSignature\":null},\"errorResponse\":null}");
        onRequest()
                .havingMethodEqualTo("GET")
                .havingPathEqualTo("/codesigningaccounts/MyAccount/certificateprofiles/MyProfile/sign/1f234bd9-16cf-4283-9ee6-a460d31207bb")
                .havingQueryStringEqualTo("api-version=2024-06-15")
                .respond()
                .withStatus(200)
                .withBody("{\"id\":\"1f234bd9-16cf-4283-9ee6-a460d31207bb\",\"status\":\"Failed\",\"result\":{\"operationId\":\"1f234bd9-16cf-4283-9ee6-a460d31207bb\",\"status\":\"Failed\",\"signature\":null,\"signingCertificate\":null,\"counterSignature\":null},\"errorResponse\":null}");

        AzureTrustedSigningService service = new AzureTrustedSigningService("http://localhost:" + port(), "token");
        SigningServicePrivateKey privateKey = service.getPrivateKey("MyAccount/MyProfile", null);

        Exception e = assertThrows(GeneralSecurityException.class, () -> service.sign(privateKey, "SHA256withRSA", "Hello".getBytes()));
        assertEquals("message", "java.io.IOException: Signing operation 1f234bd9-16cf-4283-9ee6-a460d31207bb failed: Failed", e.getMessage());
    }

    @Test
    public void testSignWithInvalidAlgorithm() throws Exception {
        SigningService service = new AzureTrustedSigningService("http://localhost:" + port(), "token");
        SigningServicePrivateKey privateKey = service.getPrivateKey("MyAccount/MyProfile", null);

        Exception e = assertThrows(GeneralSecurityException.class, () -> service.sign(privateKey, "SHA1withRSA", "Hello".getBytes()));
        assertEquals("message", "Unsupported signing algorithm: SHA1withRSA", e.getMessage());
    }

    @Test
    public void testSignWithAuthorizationError() throws Exception {
        onRequest()
                .havingMethodEqualTo("POST")
                .havingPathEqualTo("/codesigningaccounts/MyAccount/certificateprofiles/MyProfile:sign")
                .havingQueryStringEqualTo("api-version=2024-06-15")
                .respond()
                .withStatus(404)
                .withContentType("application/json")
                .withBody("{\"errorDetail\":{\"code\":\"InternalError\",\"message\":\"Response status code does not indicate success: 403 (Forbidden).\",\"target\":null}}");

        AzureTrustedSigningService service = new AzureTrustedSigningService("http://localhost:" + port(), "token");
        SigningServicePrivateKey privateKey = service.getPrivateKey("MyAccount/MyProfile", null);

        Exception e = assertThrows(GeneralSecurityException.class, () -> service.sign(privateKey, "SHA256withRSA", "Hello".getBytes()));
        assertEquals("message", "InternalError - Response status code does not indicate success: 403 (Forbidden).", e.getCause().getMessage());
    }

    @Test
    public void testSignWithValidationError() throws Exception {
        onRequest()
                .havingMethodEqualTo("POST")
                .havingPathEqualTo("/codesigningaccounts/MyAccount/certificateprofiles/MyProfile:sign")
                .havingQueryStringEqualTo("api-version=2024-06-15")
                .respond()
                .withStatus(400)
                .withContentType("application/json; charset=utf-8")
                .withBody("{\"type\":\"https://tools.ietf.org/html/rfc9110#section-15.5.1\",\"title\":\"One or more validation errors occurred.\",\"status\":400,\"errors\":{\"$.signatureAlgorithm\":[\"The JSON value could not be converted to Ess.Sign.Acs.CoreServices.DataContracts.SignatureAlgorithm. Path: $.signatureAlgorithm | LineNumber: 0 | BytePositionInLine: 29.\"]},\"traceId\":\"00-626c416541cf4708b708a4a79c17a226-d230f01dbd4875b5-00\"}");

        AzureTrustedSigningService service = new AzureTrustedSigningService("http://localhost:" + port(), "token");
        SigningServicePrivateKey privateKey = service.getPrivateKey("MyAccount/MyProfile", null);

        Exception e = assertThrows(GeneralSecurityException.class, () -> service.sign(privateKey, "SHA256withRSA", "Hello".getBytes()));
        assertEquals("message", "400 - One or more validation errors occurred.: {\"$.signatureAlgorithm\":[\"The JSON value could not be converted to Ess.Sign.Acs.CoreServices.DataContracts.SignatureAlgorithm. Path: $.signatureAlgorithm | LineNumber: 0 | BytePositionInLine: 29.\"]}", e.getCause().getMessage());
    }

    @Test
    public void testEndpointWithTrailingSlash() throws Exception {
        onRequest()
                .havingMethodEqualTo("POST")
                .havingPathEqualTo("/codesigningaccounts/MyAccount/certificateprofiles/MyProfile:sign")
                .respond()
                .withStatus(202)
                .withBody("{\"id\":\"1f234bd9-16cf-4283-9ee6-a460d31207bb\",\"status\":\"InProgress\",\"result\":{\"operationId\":\"1f234bd9-16cf-4283-9ee6-a460d31207bb\",\"status\":\"InProgress\",\"signature\":null,\"signingCertificate\":null,\"counterSignature\":null},\"errorResponse\":null}");
        onRequest()
                .havingMethodEqualTo("GET")
                .havingPathEqualTo("/codesigningaccounts/MyAccount/certificateprofiles/MyProfile/sign/1f234bd9-16cf-4283-9ee6-a460d31207bb")
                .respond()
                .withStatus(200)
                .withBody(new FileReader("target/test-classes/services/trustedsigning-sign.json"));

        SigningService service = new AzureTrustedSigningService("http://localhost:" + port() + "/", "token");
        Certificate[] chain = service.getCertificateChain("MyAccount/MyProfile");

        assertNotNull("null chain", chain);
        assertEquals("length", 4, chain.length);
    }
}
