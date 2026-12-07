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
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.AclEntry;
import java.nio.file.attribute.AclEntryPermission;
import java.nio.file.attribute.AclEntryType;
import java.nio.file.attribute.AclFileAttributeView;
import java.nio.file.attribute.PosixFileAttributeView;
import java.nio.file.attribute.PosixFilePermissions;
import java.nio.file.attribute.UserPrincipal;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.util.Collections;
import java.util.EnumSet;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.logging.Level;
import java.util.logging.Logger;

import com.cedarsoftware.util.io.JsonReader;
import org.bouncycastle.util.encoders.Base32;
import org.bouncycastle.util.encoders.DecoderException;
import org.bouncycastle.util.encoders.Hex;

import net.jsign.DigestAlgorithm;
import net.jsign.OSUtils;

/**
 * Credentials for the Certum cloud signing service. The authentication is performed with the email of the account
 * and a time-based one-time password derived from the seed provided by Certum.
 *
 * <p>A one-time password is accepted only once by the service, the access token is therefore cached on the disk
 * and reused by the subsequent invocations until it expires.</p>
 *
 * @since 8.0
 */
public class CertumCloudCredentials {

    private final Logger log = Logger.getLogger(getClass().getName());

    /** The email of the Certum account */
    private final String username;

    /** The base32 encoded seed of the one-time passwords */
    private final String seed;

    /** The URL of the identity provider */
    private String endpoint = "https://cloudsign.webnotarius.pl";

    /** Tells if the access token is cached on the disk */
    private final boolean cached;

    /** The directory caching the access tokens, or null for the default cache directory */
    private File cacheDirectory;

    /** The access token */
    private String token;

    /** The expiration time of the access token (in milliseconds since the epoch) */
    private long tokenExpiration;

    /**
     * Creates the credentials of a Certum account. The access token is cached in the default cache directory.
     *
     * @param username the email of the Certum account
     * @param seed     the base32 encoded seed of the one-time passwords
     */
    public CertumCloudCredentials(String username, String seed) {
        this.username = username;
        this.seed = seed;
        this.cached = true;
    }

    /**
     * Creates the credentials of a Certum account.
     *
     * @param username       the email of the Certum account
     * @param seed           the base32 encoded seed of the one-time passwords
     * @param cacheDirectory the directory caching the access tokens, or null to authenticate on every invocation
     */
    CertumCloudCredentials(String username, String seed, File cacheDirectory) {
        this.username = username;
        this.seed = seed;
        this.cached = cacheDirectory != null;
        this.cacheDirectory = cacheDirectory;
    }

    void setEndpoint(String endpoint) {
        this.endpoint = endpoint;
    }

    /**
     * Returns the access token, either from the cache on the disk or by authenticating with the identity provider.
     */
    public String getAccessToken() throws IOException {
        if (token == null) {
            loadAccessToken();
        }

        if (token != null && System.currentTimeMillis() < tokenExpiration) {
            return token;
        }

        Map<String, String> params = new LinkedHashMap<>();
        params.put("grant_type", "password");
        params.put("client_id", "INjfTzBSJ1b18LwtIkCZ"); // OAuth client identifier of SimplySign Desktop
        params.put("username", username);
        try {
            params.put("password", TOTP.generate(decodeSeed(seed), "HmacSHA256", System.currentTimeMillis()));
        } catch (GeneralSecurityException | DecoderException e) {
            throw new IOException("Unable to generate the Certum one-time password", e);
        }

        RESTClient client = new RESTClient(endpoint).errorHandler(response -> String.valueOf(response.get("error")));

        Map<String, ?> response;
        try {
            response = client.post("/idp/oauth2.0/accessToken", params);
        } catch (IOException e) {
            throw new IOException("Certum authentication failed, the credentials are invalid or the one-time password has already been used", e);
        }

        Object expiration = response.get("expires_in");
        long lifetime = expiration instanceof Number ? ((Number) expiration).longValue() : 900;

        token = (String) response.get("access_token");
        tokenExpiration = System.currentTimeMillis() + (lifetime - 30) * 1000;

        saveAccessToken();

        return token;
    }

    /**
     * Returns the file caching the access token of the account, or null if the access token isn't cached.
     */
    File getCacheFile() throws IOException {
        if (!cached) {
            return null;
        }
        if (cacheDirectory == null) {
            cacheDirectory = new File(OSUtils.getCacheDirectory("jsign"), "certumcloud");
        }

        MessageDigest digest = DigestAlgorithm.SHA1.getMessageDigest();
        String name = Hex.toHexString(digest.digest((endpoint + "|" + username).getBytes(StandardCharsets.UTF_8)));
        return new File(cacheDirectory, name + ".json");
    }

    /**
     * Loads the access token cached on the disk, if any.
     */
    private void loadAccessToken() {
        try {
            File file = getCacheFile();
            if (file != null && file.exists()) {
                Map<?, ?> cache = (Map<?, ?>) JsonReader.jsonToJava(new String(Files.readAllBytes(file.toPath()), StandardCharsets.UTF_8));
                String accessToken = (String) cache.get("access_token");
                long expiration = ((Number) cache.get("expiration")).longValue();

                token = accessToken;
                tokenExpiration = expiration;
            }
        } catch (Exception e) {
            // unreadable or corrupted cache
        }
    }

    /**
     * Saves the access token on the disk.
     */
    private void saveAccessToken() {
        try {
            File file = getCacheFile();
            if (file == null) {
                return;
            }
            file.getParentFile().mkdirs();

            Map<String, Object> cache = new LinkedHashMap<>();
            cache.put("access_token", token);
            cache.put("expiration", tokenExpiration);

            // the access to the file is restricted before the token is written
            Path path = file.toPath();
            if (!Files.exists(path)) {
                Files.createFile(path);
            }
            restrictAccess(path);
            Files.write(path, JsonWriter.format(cache).getBytes(StandardCharsets.UTF_8));
        } catch (IOException e) {
            // the next invocation will have to authenticate again
            log.log(Level.WARNING, "Unable to cache the Certum access token", e);
        }
    }

    /**
     * Restricts the access to the file to the current user, if the file system supports it.
     */
    private void restrictAccess(Path file) throws IOException {
        PosixFileAttributeView posix = Files.getFileAttributeView(file, PosixFileAttributeView.class);
        if (posix != null) {
            posix.setPermissions(PosixFilePermissions.fromString("rw-------"));
            return;
        }

        AclFileAttributeView acl = Files.getFileAttributeView(file, AclFileAttributeView.class);
        if (acl != null) {
            UserPrincipal user;
            try {
                user = file.getFileSystem().getUserPrincipalLookupService().lookupPrincipalByName(System.getProperty("user.name"));
            } catch (IOException e) {
                user = acl.getOwner();
            }

            AclEntry entry = AclEntry.newBuilder()
                    .setType(AclEntryType.ALLOW)
                    .setPrincipal(user)
                    .setPermissions(EnumSet.allOf(AclEntryPermission.class))
                    .build();
            acl.setAcl(Collections.singletonList(entry));
        }
    }

    /**
     * Decodes the base32 encoded seed. The seed is case-insensitive and the padding is optional.
     */
    static byte[] decodeSeed(String seed) {
        StringBuilder value = new StringBuilder(seed.trim().toUpperCase());
        while (value.length() % 8 != 0) {
            value.append('=');
        }

        return Base32.decode(value.toString());
    }
}
