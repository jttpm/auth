package com.jettcodes.auth.service;

import java.util.List;
import java.util.Optional;

import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;

import com.jettcodes.auth.entity.Auth;
import com.jettcodes.auth.exception.EmailAlreadyTakenException;
import com.jettcodes.auth.exception.RecordNotFoundException;
import com.jettcodes.auth.repository.AuthRepository;

import lombok.RequiredArgsConstructor;

@Service
@RequiredArgsConstructor
public class AuthService implements IAuthService {

    private final AuthRepository authRepository;
    private final PasswordEncoder passwordEncoder;
    private final JwtService jwtService;

    @Override
    public Auth signup(Auth auth) {
        Optional<Auth> existingAuth = authRepository.findByEmail(auth.getEmail());
        if (existingAuth.isPresent()) {
            Auth existing = existingAuth.get();
            if (existing.getCdtl() != null && !existing.getCdtl().isBlank()) {
                throw new EmailAlreadyTakenException(auth.getEmail());
            }

            existing.setCdtl(passwordEncoder.encode(auth.getCdtl()));
            return authRepository.save(existing);
        }

        auth.setCdtl(passwordEncoder.encode(auth.getCdtl()));
        return authRepository.save(auth);
    }

    @Override
    public List<Auth> findAll() {
        return authRepository.findAll();
    }

    @Override
    public Optional<Auth> findById(long id) {
        return Optional.of(authRepository.findById(id)
                .orElseThrow(() -> new RecordNotFoundException("#ID does not exist: " + id)));
    }

    @Override
    public Optional<String> login(String email, String cdtl) {
        if (email == null || cdtl == null) {
            return Optional.empty();
        }

        return authRepository.findByEmail(email)
                .filter(auth -> passwordEncoder.matches(cdtl, auth.getCdtl()))
                .map(auth -> jwtService.generateToken(auth.getEmail()));
    }

}
