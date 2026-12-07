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

import java.nio.ByteBuffer;
import java.security.GeneralSecurityException;
import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;

/**
 * Time-based one-time password generator (RFC 6238).
 *
 * @since 8.0
 */
class TOTP {

    /**
     * Generates a 6 digits password valid for 30 seconds.
     *
     * @param key       the secret key
     * @param algorithm the HMAC algorithm (HmacSHA1, HmacSHA256...)
     * @param time      the time in milliseconds since the epoch
     */
    static String generate(byte[] key, String algorithm, long time) throws GeneralSecurityException {
        Mac mac = Mac.getInstance(algorithm);
        mac.init(new SecretKeySpec(key, "RAW"));
        ByteBuffer hash = ByteBuffer.wrap(mac.doFinal(ByteBuffer.allocate(8).putLong(time / 30000).array()));

        int offset = hash.get(hash.capacity() - 1) & 0x0F;
        long value = (hash.getInt(offset) & 0x7FFFFFFF) % 1000000;

        return String.format("%06d", value);
    }
}
