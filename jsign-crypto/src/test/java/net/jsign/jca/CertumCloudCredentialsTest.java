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
import java.io.IOException;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.attribute.AclEntry;
import java.nio.file.attribute.AclFileAttributeView;
import java.nio.file.attribute.PosixFileAttributeView;
import java.nio.file.attribute.PosixFilePermissions;
import java.util.List;

import org.apache.commons.io.FileUtils;
import org.bouncycastle.util.encoders.DecoderException;
import org.junit.After;
import org.junit.Before;
import org.junit.Test;

import static net.jadler.Jadler.*;
import static org.junit.Assert.*;

public class CertumCloudCredentialsTest {

    /** Base32 encoding of the RFC 6238 test seed for HMAC-SHA256 */
    private static final String SEED = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZA====";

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
        return getTestCredentials("ebourg@apache.org", SEED, cacheDirectory);
    }

    private CertumCloudCredentials getTestCredentials(String username, String seed, File cacheDirectory) {
        CertumCloudCredentials credentials = new CertumCloudCredentials(username, seed, cacheDirectory);
        credentials.setEndpoint("http://localhost:" + port());
        return credentials;
    }

    private void mockLogin(String username) throws IOException {
        onRequest()
                .havingMethodEqualTo("POST")
                .havingPathEqualTo("/idp/oauth2.0/accessToken")
                .havingParameterEqualTo("grant_type", "password")
                .havingParameterEqualTo("username", URLEncoder.encode(username, "UTF-8")) // the form parameters aren't decoded by Jadler
                .havingParameter("client_id")
                .havingParameter("password")
                .respond()
                .withStatus(200)
                .withContentType("application/json;charset=UTF-8")
                .withBody(new FileReader("target/test-classes/services/certumcloud-login.json"));
    }

    private void verifyLoginCount(int count) {
        verifyThatRequest()
                .havingMethodEqualTo("POST")
                .havingPathEqualTo("/idp/oauth2.0/accessToken")
                .receivedTimes(count);
    }

    @Test
    public void testDecodeSeed() {
        byte[] expected = "12345678901234567890123456789012".getBytes(StandardCharsets.US_ASCII);
        assertArrayEquals("padded seed", expected, CertumCloudCredentials.decodeSeed(SEED));
        assertArrayEquals("unpadded seed", expected, CertumCloudCredentials.decodeSeed(SEED.replace("=", "")));
        assertArrayEquals("lowercase seed", expected, CertumCloudCredentials.decodeSeed(SEED.toLowerCase()));
        assertArrayEquals("seed with surrounding whitespaces", expected, CertumCloudCredentials.decodeSeed(" " + SEED + "\r\n"));
        assertArrayEquals("unpadded seed with surrounding whitespaces", expected, CertumCloudCredentials.decodeSeed(" " + SEED.replace("=", "") + "\n"));

        assertThrows(DecoderException.class, () -> CertumCloudCredentials.decodeSeed("GEZDGNBV!"));
        assertThrows(DecoderException.class, () -> CertumCloudCredentials.decodeSeed("123456"));
    }

    @Test
    public void testGetAccessToken() throws Exception {
        mockLogin("ebourg@apache.org");

        CertumCloudCredentials credentials = getTestCredentials();

        assertEquals("token", "<access_token>", credentials.getAccessToken());
        assertEquals("token", "<access_token>", credentials.getAccessToken());

        verifyLoginCount(1);
    }

    @Test
    public void testGetAccessTokenWithInvalidSeed() {
        CertumCloudCredentials credentials = getTestCredentials("ebourg@apache.org", "123456", cacheDirectory);

        Exception e = assertThrows(IOException.class, credentials::getAccessToken);
        assertEquals("message", "Unable to generate the Certum one-time password", e.getMessage());
    }

    @Test
    public void testGetAccessTokenWithAuthenticationError() throws Exception {
        onRequest()
                .havingMethodEqualTo("POST")
                .havingPathEqualTo("/idp/oauth2.0/accessToken")
                .respond()
                .withStatus(401)
                .withContentType("application/json;charset=UTF-8")
                .withBody(new FileReader("target/test-classes/services/certumcloud-login-error.json"));

        CertumCloudCredentials credentials = getTestCredentials();

        Exception e = assertThrows(IOException.class, credentials::getAccessToken);
        assertEquals("message", "Certum authentication failed, the credentials are invalid or the one-time password has already been used", e.getMessage());
    }

    @Test
    public void testGetAccessTokenWithoutCache() throws Exception {
        mockLogin("ebourg@apache.org");

        assertEquals("token", "<access_token>", getTestCredentials("ebourg@apache.org", SEED, null).getAccessToken());
        assertEquals("token", "<access_token>", getTestCredentials("ebourg@apache.org", SEED, null).getAccessToken());

        verifyLoginCount(2);
    }

    @Test
    public void testAccessTokenCache() throws Exception {
        mockLogin("ebourg@apache.org");

        assertEquals("token", "<access_token>", getTestCredentials().getAccessToken());

        File file = getTestCredentials().getCacheFile();
        assertTrue("access token not cached", file.exists());
        String content = FileUtils.readFileToString(file, StandardCharsets.UTF_8);
        assertTrue("access token missing from the cache", content.contains("\"access_token\":\"<access_token>\""));

        // the access token is reused by the next instances
        assertEquals("token", "<access_token>", getTestCredentials().getAccessToken());
        assertEquals("token", "<access_token>", getTestCredentials().getAccessToken());

        verifyLoginCount(1);
    }

    @Test
    public void testAccessTokenCacheNotWritable() throws Exception {
        mockLogin("ebourg@apache.org");

        // the cache directory can't be created under a file
        File file = new File("target/test-cache/certumcloud-" + System.nanoTime() + ".txt");
        FileUtils.writeStringToFile(file, "", StandardCharsets.UTF_8);
        try {
            File directory = new File(file, "certumcloud");

            CertumCloudCredentials credentials = getTestCredentials("ebourg@apache.org", SEED, directory);
            assertEquals("token", "<access_token>", credentials.getAccessToken());
            assertFalse("access token cached", credentials.getCacheFile().exists());

            // the next instance has to authenticate again
            assertEquals("token", "<access_token>", getTestCredentials("ebourg@apache.org", SEED, directory).getAccessToken());

            verifyLoginCount(2);
        } finally {
            assertTrue("file not deleted", file.delete());
        }
    }

    @Test
    public void testAccessTokenCachePermissions() throws Exception {
        mockLogin("ebourg@apache.org");

        assertEquals("token", "<access_token>", getTestCredentials().getAccessToken());

        // the cached access token is accessible to the current user only
        File file = getTestCredentials().getCacheFile();
        PosixFileAttributeView posix = Files.getFileAttributeView(file.toPath(), PosixFileAttributeView.class);
        AclFileAttributeView acl = Files.getFileAttributeView(file.toPath(), AclFileAttributeView.class);
        if (posix != null) {
            assertEquals("permissions", "rw-------", PosixFilePermissions.toString(posix.readAttributes().permissions()));
        } else if (acl != null) {
            List<AclEntry> entries = acl.getAcl();
            assertEquals("number of ACL entries", 1, entries.size());
            assertTrue("principal: " + entries.get(0).principal().getName(), entries.get(0).principal().getName().endsWith(System.getProperty("user.name")));
        }

        // the restricted file can still be read
        assertEquals("token", "<access_token>", getTestCredentials().getAccessToken());
        verifyLoginCount(1);
    }

    @Test
    public void testAccessTokenCacheForAnotherAccount() throws Exception {
        mockLogin("ebourg@apache.org");
        mockLogin("jane@example.com");

        assertEquals("token", "<access_token>", getTestCredentials().getAccessToken());

        // the access token of an account isn't used by another one
        CertumCloudCredentials credentials = getTestCredentials("jane@example.com", SEED, cacheDirectory);
        assertEquals("token", "<access_token>", credentials.getAccessToken());

        verifyLoginCount(2);
    }

    @Test
    public void testExpiredAccessTokenCache() throws Exception {
        mockLogin("ebourg@apache.org");

        assertEquals("token", "<access_token>", getTestCredentials().getAccessToken());

        // make the cached access token expire
        File file = getTestCredentials().getCacheFile();
        String content = FileUtils.readFileToString(file, StandardCharsets.UTF_8);
        content = content.replaceAll("\"expiration\":\\d+", "\"expiration\":" + (System.currentTimeMillis() - 1000));
        FileUtils.writeStringToFile(file, content, StandardCharsets.UTF_8);

        assertEquals("token", "<access_token>", getTestCredentials().getAccessToken());

        verifyLoginCount(2);
    }

    @Test
    public void testCorruptedAccessTokenCache() throws Exception {
        mockLogin("ebourg@apache.org");

        assertEquals("token", "<access_token>", getTestCredentials().getAccessToken());

        FileUtils.writeStringToFile(getTestCredentials().getCacheFile(), "{\"access_token\":", StandardCharsets.UTF_8);

        assertEquals("token", "<access_token>", getTestCredentials().getAccessToken());

        verifyLoginCount(2);
    }
}
