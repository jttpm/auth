package com.jettcodes.auth.config;

import java.io.IOException;
import java.io.InputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.interfaces.RSAPrivateKey;
import java.security.interfaces.RSAPublicKey;

import org.springframework.beans.factory.annotation.Value;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.security.converter.RsaKeyConverters;
import org.springframework.security.oauth2.core.DelegatingOAuth2TokenValidator;
import org.springframework.security.oauth2.core.OAuth2Error;
import org.springframework.security.oauth2.core.OAuth2TokenValidator;
import org.springframework.security.oauth2.core.OAuth2TokenValidatorResult;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.security.oauth2.jwt.JwtDecoder;
import org.springframework.security.oauth2.jwt.JwtEncoder;
import org.springframework.security.oauth2.jwt.JwtValidators;
import org.springframework.security.oauth2.jwt.NimbusJwtDecoder;
import org.springframework.security.oauth2.jwt.NimbusJwtEncoder;

import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jose.jwk.RSAKey;
import com.nimbusds.jose.jwk.source.ImmutableJWKSet;
@Configuration
public class JwtConfig {

    @Bean
    JwtEncoder jwtEncoder(
            @Value("${security.jwt.private-key}") String privateKeyPath,
            @Value("${security.jwt.public-key}") String publicKeyPath) throws IOException {
        RSAPrivateKey privateKey = readPrivateKey(privateKeyPath);
        RSAPublicKey publicKey = readPublicKey(publicKeyPath);
        RSAKey rsaKey = new RSAKey.Builder(publicKey).privateKey(privateKey).build();

        return new NimbusJwtEncoder(new ImmutableJWKSet<>(new JWKSet(rsaKey)));
    }

    @Bean
    JwtDecoder jwtDecoder(@Value("${security.jwt.public-key}") String publicKeyPath) throws IOException {
        return NimbusJwtDecoder.withPublicKey(readPublicKey(publicKeyPath)).build();
    }

    @Bean
    JwtDecoder googleIdTokenDecoder(@Value("${security.google.client-id}") String clientId) {
        NimbusJwtDecoder decoder = NimbusJwtDecoder
                .withJwkSetUri("https://www.googleapis.com/oauth2/v3/certs")
                .build();

        OAuth2TokenValidator<Jwt> issuerValidator = jwt -> {
            String issuer = String.valueOf(jwt.getIssuer());
            return "https://accounts.google.com".equals(issuer) || "accounts.google.com".equals(issuer)
                    ? OAuth2TokenValidatorResult.success()
                    : OAuth2TokenValidatorResult.failure(
                            new OAuth2Error("invalid_token", "Invalid Google ID token issuer", null));
        };
        OAuth2TokenValidator<Jwt> audienceValidator = jwt -> jwt.getAudience().contains(clientId)
                ? OAuth2TokenValidatorResult.success()
                : OAuth2TokenValidatorResult.failure(
                        new OAuth2Error("invalid_token", "Google ID token audience mismatch", null));
        OAuth2TokenValidator<Jwt> verifiedEmailValidator = jwt -> Boolean.TRUE
                .equals(jwt.getClaimAsBoolean("email_verified"))
                        ? OAuth2TokenValidatorResult.success()
                        : OAuth2TokenValidatorResult.failure(
                                new OAuth2Error("invalid_token", "Google email is not verified", null));

        decoder.setJwtValidator(new DelegatingOAuth2TokenValidator<>(
                JwtValidators.createDefault(),
                issuerValidator,
                audienceValidator,
                verifiedEmailValidator));
        return decoder;
    }

    private RSAPrivateKey readPrivateKey(String path) throws IOException {
        try (InputStream input = Files.newInputStream(Path.of(path))) {
            return RsaKeyConverters.pkcs8().convert(input);
        }
    }

    private RSAPublicKey readPublicKey(String path) throws IOException {
        try (InputStream input = Files.newInputStream(Path.of(path))) {
            return RsaKeyConverters.x509().convert(input);
        }
    }
}
