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

import java.security.KeyStore;
import java.security.KeyStoreException;
import java.security.cert.Certificate;
import java.util.Collections;
import java.util.List;

import org.junit.Test;

import static org.junit.Assert.*;

public class SigningServiceKeyStoreTest {

    private static class TestSigningService implements SigningService {

        @Override
        public String getName() {
            return "Test";
        }

        @Override
        public List<String> aliases() {
            return Collections.singletonList("foo");
        }

        @Override
        public Certificate[] getCertificateChain(String alias) {
            return null;
        }

        @Override
        public SigningServicePrivateKey getPrivateKey(String alias, char[] password) {
            return new SigningServicePrivateKey(alias, "RSA", this);
        }

        @Override
        public byte[] sign(SigningServicePrivateKey privateKey, String algorithm, byte[] data) {
            return null;
        }
    }

    private KeyStore getKeyStore(SigningService service) throws Exception {
        KeyStore keystore = KeyStore.getInstance("TEST", new SigningServiceJcaProvider(service));
        keystore.load(null, "".toCharArray());
        return keystore;
    }

    @Test
    public void testContainsAliasFromAliases() throws Exception {
        KeyStore keystore = getKeyStore(new TestSigningService());

        assertTrue("foo", keystore.containsAlias("foo"));
        assertTrue("foo", keystore.isKeyEntry("foo"));
        assertFalse("bar", keystore.containsAlias("bar"));
        assertFalse("bar", keystore.isKeyEntry("bar"));
    }

    @Test
    public void testContainsAliasOverridden() throws Exception {
        KeyStore keystore = getKeyStore(new TestSigningService() {
            @Override
            public List<String> aliases() {
                return Collections.emptyList();
            }

            @Override
            public boolean containsAlias(String alias) {
                return "bar".equals(alias);
            }
        });

        assertTrue("bar", keystore.containsAlias("bar"));
        assertTrue("bar", keystore.isKeyEntry("bar"));
        assertFalse("foo", keystore.containsAlias("foo"));
        assertFalse("foo", keystore.isKeyEntry("foo"));
    }

    @Test
    public void testContainsAliasWithError() throws Exception {
        KeyStore keystore = getKeyStore(new TestSigningService() {
            @Override
            public boolean containsAlias(String alias) throws KeyStoreException {
                throw new KeyStoreException("Service unavailable");
            }
        });

        Exception e = assertThrows(KeyStoreException.class, () -> keystore.isKeyEntry("foo"));
        assertEquals("message", "Service unavailable", e.getMessage());
    }
}
