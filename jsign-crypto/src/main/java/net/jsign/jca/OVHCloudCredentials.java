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
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.Map;

/**
 * Credentials for the OVHcloud API, either a personal access token or a service account.
 *
 * @since 8.0
 */
public class OVHCloudCredentials {

    /** The URL of the authorization server, deduced from the client id if null */
    private String endpoint;

    /** The authorization servers by region (the prefix of the client id) */
    private final Map<String, String> endpoints = new HashMap<>();
    {
        endpoints.put("EU", "https://www.ovh.com");
        endpoints.put("CA", "https://ca.ovh.com");
        endpoints.put("US", "https://us.ovhcloud.com");
    }

    /** The identifier of the service account */
    private String clientId;

    /** The secret of the service account */
    private String clientSecret;

    /** The access token */
    private String token;

    /**
     * Creates the OVHcloud credentials from either a personal access token,
     * or the concatenated parameters of a service account (<tt>clientId|clientSecret</tt>).
     *
     * @param credentials the personal access token, or <tt>clientId|clientSecret</tt>
     * @throws IllegalArgumentException if the credentials are malformed
     */
    public OVHCloudCredentials(String credentials) {
        String[] elements = credentials.split("\\|", 2);
        if (elements.length == 1) {
            token = credentials;
        } else {
            clientId = elements[0];
            clientSecret = elements[1];
        }
    }

    /**
     * Creates the OVHcloud credentials from the parameters of a service account.
     *
     * @param clientId     the identifier of the service account (for example <tt>EU.0123456789abcdef</tt>)
     * @param clientSecret the secret of the service account
     */
    public OVHCloudCredentials(String clientId, String clientSecret) {
        this.clientId = clientId;
        this.clientSecret = clientSecret;
    }

    void setEndpoint(String endpoint) {
        this.endpoint = endpoint;
    }

    /**
     * Returns the URL of the authorization server. It depends on the region of the account,
     * which is the prefix of the client id (for example <tt>EU.0123456789abcdef</tt>).
     */
    String getEndpoint() {
        return endpoint != null ? endpoint : endpoints.getOrDefault(clientId.split("\\.")[0], "https://www.ovh.com");
    }

    /**
     * Returns the access token, requested with the service account if necessary.
     */
    public String getAccessToken() throws IOException {
        if (token == null) {
            Map<String, String> request = new LinkedHashMap<>();
            request.put("grant_type", "client_credentials");
            request.put("client_id", clientId);
            request.put("client_secret", clientSecret);
            request.put("scope", "all");

            RESTClient client = new RESTClient(getEndpoint())
                    .errorHandler(response -> String.valueOf(response.get("error")));
            Map<String, ?> response = client.post("/auth/oauth2/token", request);
            token = (String) response.get("access_token");
        }

        return token;
    }
}
