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

import org.junit.After;
import org.junit.Before;
import org.junit.Test;

import static net.jadler.Jadler.*;
import static org.junit.Assert.*;

public class OVHCloudCredentialsTest {

    @Before
    public void setUp() {
        initJadler().withDefaultResponseStatus(404);
    }

    @After
    public void tearDown() {
        closeJadler();
    }

    @Test
    public void testGetEndpoint() {
        assertEquals("EU endpoint", "https://www.ovh.com", new OVHCloudCredentials("EU.0123456789abcdef", "secret").getEndpoint());
        assertEquals("CA endpoint", "https://ca.ovh.com", new OVHCloudCredentials("CA.0123456789abcdef", "secret").getEndpoint());
        assertEquals("US endpoint", "https://us.ovhcloud.com", new OVHCloudCredentials("US.0123456789abcdef", "secret").getEndpoint());
        assertEquals("default endpoint", "https://www.ovh.com", new OVHCloudCredentials("0123456789abcdef", "secret").getEndpoint());
    }

    @Test
    public void testGetAccessTokenWithToken() throws Exception {
        OVHCloudCredentials credentials = new OVHCloudCredentials("eyJhbGciOiJFZERTQSJ9.eyJ0b2tlbiI6IkpzaWduIn0.c2lnbmF0dXJl");

        assertEquals("token", "eyJhbGciOiJFZERTQSJ9.eyJ0b2tlbiI6IkpzaWduIn0.c2lnbmF0dXJl", credentials.getAccessToken());

        // no request sent to the authorization server
        verifyThatRequest().receivedNever();
    }

    @Test
    public void testGetAccessTokenWithServiceAccount() throws Exception {
        onRequest()
                .havingMethodEqualTo("POST")
                .havingPathEqualTo("/auth/oauth2/token")
                .havingBodyEqualTo("grant_type=client_credentials&client_id=EU.0123456789abcdef&client_secret=0123456789abcdef0123456789abcdef&scope=all")
                .respond()
                .withStatus(200)
                .withContentType("application/json")
                .withBody("{\"access_token\":\"eyJhbGciOiJFZERTQSJ9.eyJ0b2tlbiI6IkpzaWduIn0.c2lnbmF0dXJl\",\"token_type\":\"Bearer\",\"expires_in\":3599,\"scope\":\"all\"}");

        OVHCloudCredentials credentials = new OVHCloudCredentials("EU.0123456789abcdef|0123456789abcdef0123456789abcdef");
        credentials.setEndpoint("http://localhost:" + port());

        assertEquals("token", "eyJhbGciOiJFZERTQSJ9.eyJ0b2tlbiI6IkpzaWduIn0.c2lnbmF0dXJl", credentials.getAccessToken());
        assertEquals("token", "eyJhbGciOiJFZERTQSJ9.eyJ0b2tlbiI6IkpzaWduIn0.c2lnbmF0dXJl", credentials.getAccessToken());

        // the access token is requested only once
        verifyThatRequest().receivedOnce();
    }

    @Test
    public void testGetAccessTokenWithInvalidServiceAccount() {
        onRequest()
                .havingMethodEqualTo("POST")
                .havingPathEqualTo("/auth/oauth2/token")
                .respond()
                .withStatus(403)
                .withContentType("application/json")
                .withBody("{\"error\":\"invalid_client\"}");

        OVHCloudCredentials credentials = new OVHCloudCredentials("EU.0123456789abcdef", "invalid");
        credentials.setEndpoint("http://localhost:" + port());

        Exception e = assertThrows(IOException.class, credentials::getAccessToken);
        assertEquals("message", "invalid_client", e.getMessage());
    }
}
