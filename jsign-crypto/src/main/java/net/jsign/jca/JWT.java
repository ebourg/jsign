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
import java.util.Arrays;
import java.util.Base64;
import java.util.Map;

import com.cedarsoftware.util.io.JsonReader;

/**
 * JSON Web Token (RFC 7519). Only the claims are decoded, the signature isn't verified.
 *
 * @since 8.0
 */
class JWT {

    /** The claims of the token */
    private final Map<String, ?> claims;

    private JWT(Map<String, ?> claims) {
        this.claims = claims;
    }

    /**
     * Parses the token specified.
     *
     * @param token the encoded token (<tt>header.payload.signature</tt>)
     * @throws IllegalArgumentException if the token isn't a valid JWT
     */
    public static JWT parse(String token) {
        String[] parts = token.split("\\.", -1);
        if (parts.length != 3) {
            throw new IllegalArgumentException("Invalid JWT, 3 parts expected");
        }

        try {
            decode(parts[0]);
            return new JWT(decode(parts[1]));
        } catch (RuntimeException e) {
            throw new IllegalArgumentException("Invalid JWT: " + e.getMessage(), e);
        }
    }

    private static Map<String, ?> decode(String part) {
        String json = new String(Base64.getUrlDecoder().decode(part), StandardCharsets.UTF_8);
        if (!json.trim().startsWith("{")) {
            // checked before parsing because json-io also returns a map for the arrays
            throw new IllegalArgumentException("JSON object expected");
        }
        return JsonReader.jsonToMaps(json);
    }

    /**
     * Returns the claims of the token.
     */
    public Map<String, ?> getClaims() {
        return claims;
    }

    /**
     * Returns the expiration time of the token (<tt>exp</tt> claim) in seconds since the epoch, or <tt>null</tt> if not specified.
     */
    public Long getExpiration() {
        Object exp = claims.get("exp");
        return exp instanceof Number ? ((Number) exp).longValue() : null;
    }

    /**
     * Returns the recipient of the token (<tt>aud</tt> claim).
     */
    public String getAudience() {
        Object aud = claims.get("aud");
        return aud instanceof String ? (String) aud : null;
    }

    /**
     * Tells if the token is intended for one of the recipients specified.
     *
     * @param audiences the recipients accepted
     */
    public boolean hasAudience(String... audiences) {
        return Arrays.asList(audiences).contains(getAudience());
    }

    /**
     * Tells if the token has expired.
     */
    public boolean isExpired() {
        Long expiration = getExpiration();
        return expiration != null && expiration < System.currentTimeMillis() / 1000;
    }
}
