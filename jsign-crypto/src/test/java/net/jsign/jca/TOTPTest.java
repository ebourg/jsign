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
import java.security.NoSuchAlgorithmException;

import org.junit.Test;

import static org.junit.Assert.*;

/**
 * Tests with the vectors of the RFC 6238 (Appendix B) truncated to 6 digits.
 */
public class TOTPTest {

    @Test
    public void testGenerateSHA1() throws Exception {
        byte[] key = "12345678901234567890".getBytes(StandardCharsets.US_ASCII);

        assertEquals("T=59", "287082", TOTP.generate(key, "HmacSHA1", 59000L));
        assertEquals("T=1111111109", "081804", TOTP.generate(key, "HmacSHA1", 1111111109000L));
        assertEquals("T=1111111111", "050471", TOTP.generate(key, "HmacSHA1", 1111111111000L));
        assertEquals("T=1234567890", "005924", TOTP.generate(key, "HmacSHA1", 1234567890000L));
        assertEquals("T=2000000000", "279037", TOTP.generate(key, "HmacSHA1", 2000000000000L));
        assertEquals("T=20000000000", "353130", TOTP.generate(key, "HmacSHA1", 20000000000000L));
    }

    @Test
    public void testGenerateSHA256() throws Exception {
        byte[] key = "12345678901234567890123456789012".getBytes(StandardCharsets.US_ASCII);

        assertEquals("T=59", "119246", TOTP.generate(key, "HmacSHA256", 59000L));
        assertEquals("T=1111111109", "084774", TOTP.generate(key, "HmacSHA256", 1111111109000L));
        assertEquals("T=1111111111", "062674", TOTP.generate(key, "HmacSHA256", 1111111111000L));
        assertEquals("T=1234567890", "819424", TOTP.generate(key, "HmacSHA256", 1234567890000L));
        assertEquals("T=2000000000", "698825", TOTP.generate(key, "HmacSHA256", 2000000000000L));
        assertEquals("T=20000000000", "737706", TOTP.generate(key, "HmacSHA256", 20000000000000L));
    }

    @Test
    public void testGenerateSamePasswordDuringThePeriod() throws Exception {
        byte[] key = "12345678901234567890".getBytes(StandardCharsets.US_ASCII);

        assertEquals("start of the period", "287082", TOTP.generate(key, "HmacSHA1", 30000L));
        assertEquals("end of the period", "287082", TOTP.generate(key, "HmacSHA1", 59999L));
        assertNotEquals("next period", "287082", TOTP.generate(key, "HmacSHA1", 60000L));
    }

    @Test
    public void testGenerateWithInvalidAlgorithm() {
        byte[] key = "12345678901234567890".getBytes(StandardCharsets.US_ASCII);

        assertThrows(NoSuchAlgorithmException.class, () -> TOTP.generate(key, "HmacJSIGN", 59000L));
    }
}
