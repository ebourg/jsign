/*
 * Copyright 2023 Emmanuel Bourg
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
import java.security.KeyStore;
import java.security.PrivateKey;
import java.security.Signature;

import org.junit.Test;

import net.jsign.DigestAlgorithm;
import net.jsign.KeyStoreType;
import net.jsign.YubikeyTest;

import static net.jadler.Jadler.*;
import static org.junit.Assert.*;

public class JsignJcaProviderTest {

    @Test
    public void testServices() {
        JsignJcaProvider provider = new JsignJcaProvider();

        for (KeyStoreType type : KeyStoreType.values()) {
            assertNotNull("KeyStore " + type.name(), provider.getService("KeyStore", type.name()));
        }

        for (String alg : new String[]{"RSA", "ECDSA"}) {
            for (DigestAlgorithm digest : DigestAlgorithm.values()) {
                if (digest != DigestAlgorithm.MD5) {
                    String algorithm = digest.name() + "with" + alg;
                    assertNotNull("Signature " + algorithm, provider.getService("Signature", algorithm));
                }
            }
        }
    }

    @Test
    public void testKeyStoreSigningService() throws Exception {
        JsignJcaProvider provider = new JsignJcaProvider("https://cs-try.ssl.com");

        KeyStore keystore = KeyStore.getInstance("ESIGNER", provider);
        keystore.load(null, "esigner_demo|esignerDemo#1".toCharArray());
        String alias = keystore.aliases().nextElement();

        PrivateKey key = (PrivateKey) keystore.getKey(alias, "RDXYgV9qju+6/7GnMf1vCbKexXVJmUVr+86Wq/8aIGg=".toCharArray());
        assertNotNull("key not found", key);

        Signature signature = Signature.getInstance("SHA256withRSA", provider);
        signature.initSign(key);
        signature.update("Lorem ipsum dolor sit amet".getBytes());

        assertNotNull("Signature", signature.sign());
    }

    @Test
    public void testKeyStorePKCS11() throws Exception {
        YubikeyTest.assumeYubikey();

        JsignJcaProvider provider = new JsignJcaProvider();

        KeyStore keystore = KeyStore.getInstance("YUBIKEY", provider);
        keystore.load(null, "123456".toCharArray());
        String alias = keystore.aliases().nextElement();

        PrivateKey key = (PrivateKey) keystore.getKey(alias, null);
        assertNotNull("key not found", key);

        Signature signature = Signature.getInstance("SHA256withRSA", provider);
        signature.initSign(key);
        signature.update("Lorem ipsum dolor sit amet".getBytes());

        assertNotNull("Signature", signature.sign());
    }

    @Test
    public void testKeyStorePKCS12() throws Exception {
        JsignJcaProvider provider = new JsignJcaProvider("../jsign-core/src/test/resources/keystores/keystore.p12");

        KeyStore keystore = KeyStore.getInstance("PKCS12", provider);
        keystore.load(null, "password".toCharArray());
        String alias = keystore.aliases().nextElement();

        PrivateKey key = (PrivateKey) keystore.getKey(alias, "password".toCharArray());
        assertNotNull("key not found", key);

        Signature signature = Signature.getInstance("SHA256withRSA", provider);
        signature.initSign(key);
        signature.update("Lorem ipsum dolor sit amet".getBytes());

        assertNotNull("Signature", signature.sign());
    }

    @Test
    public void testContainsAliasPKCS12() throws Exception {
        JsignJcaProvider provider = new JsignJcaProvider("../jsign-core/src/test/resources/keystores/keystore.p12");

        KeyStore keystore = KeyStore.getInstance("PKCS12", provider);
        keystore.load(null, "password".toCharArray());

        assertTrue("alias not found", keystore.containsAlias("test"));
        assertTrue("not a key entry", keystore.isKeyEntry("test"));
        assertFalse("unknown alias found", keystore.containsAlias("unknown"));
        assertFalse("unknown alias is a key entry", keystore.isKeyEntry("unknown"));
    }

    @Test
    public void testCertificateChainGoogleCloud() throws Exception {
        JsignJcaProvider provider = new JsignJcaProvider("projects/fifth-glazing-123/locations/global/keyRings/jsignkeyring");

        KeyStore keystore = KeyStore.getInstance("GOOGLECLOUD", provider);
        keystore.load(null, "token".toCharArray());

        // the certificate chain is given to jarsigner and not to the keystore (#271)
        assertNull("certificate chain", keystore.getCertificateChain("test/cryptoKeyVersions/1"));
    }

    @Test
    public void testContainsAliasTrustedSigning() throws Exception {
        initJadler().withDefaultResponseStatus(404);
        try {
            onRequest()
                    .havingMethodEqualTo("POST")
                    .havingPathEqualTo("/codesigningaccounts/MyAccount/certificateprofiles/MyProfile:sign")
                    .respond()
                    .withStatus(202)
                    .withBody("{\"id\":\"1f234bd9-16cf-4283-9ee6-a460d31207bb\",\"status\":\"InProgress\"}");
            onRequest()
                    .havingMethodEqualTo("GET")
                    .havingPathEqualTo("/codesigningaccounts/MyAccount/certificateprofiles/MyProfile/sign/1f234bd9-16cf-4283-9ee6-a460d31207bb")
                    .respond()
                    .withStatus(200)
                    .withBody(new FileReader("target/test-classes/services/trustedsigning-sign.json"));

            JsignJcaProvider provider = new JsignJcaProvider("http://localhost:" + port());

            KeyStore keystore = KeyStore.getInstance("TRUSTEDSIGNING", provider);
            keystore.load(null, "token".toCharArray());

            // apksigner checks if the alias is a key entry before signing (#292)
            assertTrue("alias not found", keystore.containsAlias("MyAccount/MyProfile"));
            assertTrue("not a key entry", keystore.isKeyEntry("MyAccount/MyProfile"));
        } finally {
            closeJadler();
        }
    }
}
