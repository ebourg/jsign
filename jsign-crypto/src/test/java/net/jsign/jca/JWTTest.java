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

import java.nio.charset.StandardCharsets;
import java.util.Base64;

import org.junit.Test;

import static org.junit.Assert.*;

public class JWTTest {

    /**
     * Builds an unsigned token with the claims specified.
     */
    public static String token(String claims) {
        Base64.Encoder encoder = Base64.getUrlEncoder().withoutPadding();
        return encoder.encodeToString("{\"alg\":\"RS256\",\"typ\":\"JWT\"}".getBytes(StandardCharsets.UTF_8))
                + "." + encoder.encodeToString(claims.getBytes(StandardCharsets.UTF_8))
                + "." + encoder.encodeToString("signature".getBytes(StandardCharsets.UTF_8));
    }

    @Test
    public void testParse() {
        JWT jwt = JWT.parse(token("{\"aud\":\"https://codesigning.azure.net\",\"exp\":1733409130,\"tid\":\"00000000-0000-0000-0000-000000000000\"}"));

        assertEquals("tid", "00000000-0000-0000-0000-000000000000", jwt.getClaims().get("tid"));
        assertEquals("expiration", Long.valueOf(1733409130), jwt.getExpiration());
        assertEquals("audience", "https://codesigning.azure.net", jwt.getAudience());
    }

    @Test
    public void testParseWithMultipleAudiences() {
        JWT jwt = JWT.parse(token("{\"aud\":[\"https://codesigning.azure.net\",\"https://vault.azure.net\"]}"));

        assertNull("audience", jwt.getAudience());
    }

    @Test
    public void testParseWithoutClaims() {
        JWT jwt = JWT.parse(token("{}"));

        assertTrue("claims", jwt.getClaims().isEmpty());
        assertNull("expiration", jwt.getExpiration());
        assertNull("audience", jwt.getAudience());
        assertFalse("expired", jwt.isExpired());
    }

    @Test
    public void testParseInvalidStructure() {
        Exception e = assertThrows(IllegalArgumentException.class, () -> JWT.parse("token"));
        assertEquals("message", "Invalid JWT, 3 parts expected", e.getMessage());

        assertThrows(IllegalArgumentException.class, () -> JWT.parse("a.b.c.d"));
    }

    @Test
    public void testParseInvalidBase64() {
        assertThrows(IllegalArgumentException.class, () -> JWT.parse("eyJhbGciOiJSUzI1NiJ9.!!!.c2lnbmF0dXJl"));
    }

    @Test
    public void testParseInvalidJson() {
        String token = token("{}");
        String header = token.substring(0, token.indexOf('.'));
        String payload = Base64.getUrlEncoder().withoutPadding().encodeToString("not json".getBytes(StandardCharsets.UTF_8));

        assertThrows(IllegalArgumentException.class, () -> JWT.parse(header + "." + payload + ".c2lnbmF0dXJl"));
    }

    @Test
    public void testParseJsonArray() {
        assertThrows(IllegalArgumentException.class, () -> JWT.parse(token("[1, 2, 3]")));
    }

    @Test
    public void testHasAudience() {
        JWT jwt = JWT.parse(token("{\"aud\":\"https://codesigning.azure.net\"}"));
        assertTrue("audience found", jwt.hasAudience("https://codesigning.azure.net"));
        assertTrue("audience found in the list", jwt.hasAudience("https://vault.azure.net", "https://codesigning.azure.net"));
        assertFalse("audience not found", jwt.hasAudience("https://vault.azure.net"));
        assertFalse("audience not specified", JWT.parse(token("{}")).hasAudience("https://vault.azure.net"));
    }

    @Test
    public void testIsExpired() {
        long now = System.currentTimeMillis() / 1000;

        assertTrue("expired 1 minute ago", JWT.parse(token("{\"exp\":" + (now - 60) + "}")).isExpired());
        assertFalse("expires in 1 hour", JWT.parse(token("{\"exp\":" + (now + 3600) + "}")).isExpired());
    }
}
