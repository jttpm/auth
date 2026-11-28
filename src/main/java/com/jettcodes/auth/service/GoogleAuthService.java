package com.jettcodes.auth.service;

import java.util.Optional;

import org.springframework.beans.factory.annotation.Qualifier;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.security.oauth2.jwt.JwtDecoder;
import org.springframework.security.oauth2.jwt.JwtException;
import org.springframework.stereotype.Service;

import com.jettcodes.auth.entity.Auth;
import com.jettcodes.auth.repository.AuthRepository;

@Service
public class GoogleAuthService {

    private final AuthRepository authRepository;
    private final JwtService jwtService;
    private final JwtDecoder googleIdTokenDecoder;

    public GoogleAuthService(
            AuthRepository authRepository,
            JwtService jwtService,
            @Qualifier("googleIdTokenDecoder") JwtDecoder googleIdTokenDecoder) {
        this.authRepository = authRepository;
        this.jwtService = jwtService;
        this.googleIdTokenDecoder = googleIdTokenDecoder;
    }

    public Optional<String> login(String idToken) {
        if (idToken == null || idToken.isBlank()) {
            return Optional.empty();
        }

        final Jwt googleIdentity;
        try {
            googleIdentity = googleIdTokenDecoder.decode(idToken);
        } catch (JwtException exception) {
            return Optional.empty();
        }

        String email = googleIdentity.getClaimAsString("email");
        if (email == null || email.isBlank()) {
            return Optional.empty();
        }

        Auth user = authRepository.findByEmail(email)
                .orElseGet(() -> authRepository.save(new Auth(
                        null,
                        googleIdentity.getClaimAsString("name"),
                        email,
                        null)));

        return Optional.of(jwtService.generateToken(user.getEmail()));
    }
}
