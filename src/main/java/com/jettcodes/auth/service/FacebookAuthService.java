package com.jettcodes.auth.service;

import java.nio.charset.StandardCharsets;
import java.util.HexFormat;
import java.util.Optional;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;

import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Service;
import org.springframework.web.client.RestClient;

import com.fasterxml.jackson.annotation.JsonIgnoreProperties;
import com.fasterxml.jackson.annotation.JsonProperty;
import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.jettcodes.auth.entity.Auth;
import com.jettcodes.auth.repository.AuthRepository;

@Service
public class FacebookAuthService {

    private static final RestClient FACEBOOK_GRAPH_API = RestClient.create();
    private static final ObjectMapper OBJECT_MAPPER = new ObjectMapper();

    private final AuthRepository authRepository;
    private final JwtService jwtService;
    private final String appId;
    private final String appSecret;

    public FacebookAuthService(
            AuthRepository authRepository,
            JwtService jwtService,
            @Value("${security.facebook.client-id}") String appId,
            @Value("${security.facebook.client-secret}") String appSecret) {
        this.authRepository = authRepository;
        this.jwtService = jwtService;
        this.appId = appId;
        this.appSecret = appSecret;
    }

    public Optional<String> login(String userAccessToken) {
        if (userAccessToken == null || userAccessToken.isBlank()) {
            return Optional.empty();
        }

        String debugResponseBody = FACEBOOK_GRAPH_API.get()
                .uri(uriBuilder -> uriBuilder
                        .scheme("https")
                        .host("graph.facebook.com")
                        .path("/debug_token")
                        .queryParam("input_token", userAccessToken)
                        .queryParam("access_token", appId + "|" + appSecret)
                        .build())
                .retrieve()
                .body(String.class);
        FacebookDebugResponse debugResponse = parseJson(debugResponseBody, FacebookDebugResponse.class);

        if (debugResponse == null
                || debugResponse.data() == null
                || !debugResponse.data().isValid()
                || !appId.equals(debugResponse.data().appId())
                || debugResponse.data().userId() == null) {
            return Optional.empty();
        }

        String profileBody = FACEBOOK_GRAPH_API.get()
                .uri(uriBuilder -> uriBuilder
                        .scheme("https")
                        .host("graph.facebook.com")
                        .path("/me")
                        .queryParam("fields", "id,name,email")
                        .queryParam("access_token", userAccessToken)
                        .queryParam("appsecret_proof", appSecretProof(userAccessToken))
                        .build())
                .retrieve()
                .body(String.class);
        FacebookUserProfile profile = parseJson(profileBody, FacebookUserProfile.class);

        if (profile == null
                || !debugResponse.data().userId().equals(profile.id())
                || profile.email() == null
                || profile.email().isBlank()) {
            return Optional.empty();
        }

        Auth user = authRepository.findByEmail(profile.email())
                .orElseGet(() -> authRepository.save(new Auth(
                        null,
                        profile.name(),
                        profile.email(),
                        null)));

        return Optional.of(jwtService.generateToken(user.getEmail()));
    }

    private <T> T parseJson(String body, Class<T> responseType) {
        try {
            return OBJECT_MAPPER.readValue(body, responseType);
        } catch (JsonProcessingException exception) {
            throw new IllegalStateException("Facebook returned an invalid JSON response", exception);
        }
    }

    private String appSecretProof(String userAccessToken) {
        try {
            Mac hmac = Mac.getInstance("HmacSHA256");
            hmac.init(new SecretKeySpec(appSecret.getBytes(StandardCharsets.UTF_8), "HmacSHA256"));
            return HexFormat.of().formatHex(hmac.doFinal(userAccessToken.getBytes(StandardCharsets.UTF_8)));
        } catch (java.security.GeneralSecurityException exception) {
            throw new IllegalStateException("Unable to create Facebook app secret proof", exception);
        }
    }

    @JsonIgnoreProperties(ignoreUnknown = true)
    public record FacebookDebugResponse(FacebookDebugData data) {
    }

    @JsonIgnoreProperties(ignoreUnknown = true)
    public record FacebookDebugData(
            @JsonProperty("is_valid") boolean isValid,
            @JsonProperty("app_id") String appId,
            @JsonProperty("user_id") String userId) {
    }

    @JsonIgnoreProperties(ignoreUnknown = true)
    public record FacebookUserProfile(
            String id,
            String name,
            String email) {
    }
}
