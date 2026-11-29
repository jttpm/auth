package com.jettcodes.auth.controller;

import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import com.jettcodes.auth.dto.FacebookLoginRequest;
import com.jettcodes.auth.dto.GoogleLoginRequest;
import com.jettcodes.auth.dto.LoginResponse;
import com.jettcodes.auth.entity.Auth;
import com.jettcodes.auth.service.FacebookAuthService;
import com.jettcodes.auth.service.GoogleAuthService;
import com.jettcodes.auth.service.IAuthService;
import com.jettcodes.auth.service.JwtService;

import lombok.RequiredArgsConstructor;

@RestController
@RequestMapping("/auth")
@RequiredArgsConstructor
public class AuthController {

        private final IAuthService authService;
        private final GoogleAuthService googleAuthService;
        private final FacebookAuthService facebookAuthService;
        private final JwtService jwtService;

        @PostMapping("/signup")
        public ResponseEntity<LoginResponse> signup(@RequestBody Auth auth) {
                Auth createdAuth = authService.signup(auth);
                return ResponseEntity.status(HttpStatus.CREATED)
                                .body(new LoginResponse(
                                                true,
                                                "Account created successfully",
                                                jwtService.generateToken(createdAuth.getEmail()),
                                                "Bearer",
                                                JwtService.TOKEN_TTL_SECONDS));
        }

        @PostMapping("/login")
        public ResponseEntity<LoginResponse> login(@RequestBody Auth auth) {
                return authService.login(auth.getEmail(), auth.getCdtl())
                                .map(accessToken -> ResponseEntity.ok(new LoginResponse(
                                                true,
                                                "Login successful",
                                                accessToken,
                                                "Bearer",
                                                JwtService.TOKEN_TTL_SECONDS)))
                                .orElseGet(() -> ResponseEntity.status(HttpStatus.UNAUTHORIZED)
                                                .body(new LoginResponse(
                                                                false,
                                                                "Invalid email or password",
                                                                null,
                                                                null,
                                                                null)));
        }

        @PostMapping("/google")
        public ResponseEntity<LoginResponse> googleLogin(@RequestBody GoogleLoginRequest request) {
                return googleAuthService.login(request.idToken())
                                .map(accessToken -> ResponseEntity.ok(new LoginResponse(
                                                true,
                                                "Login successful",
                                                accessToken,
                                                "Bearer",
                                                JwtService.TOKEN_TTL_SECONDS)))
                                .orElseGet(() -> ResponseEntity.status(HttpStatus.UNAUTHORIZED)
                                                .body(new LoginResponse(
                                                                false,
                                                                "Invalid Google credentials",
                                                                null,
                                                                null,
                                                                null)));
        }

        @PostMapping("/facebook")
        public ResponseEntity<LoginResponse> facebookLogin(@RequestBody FacebookLoginRequest request) {
                return facebookAuthService.login(request.accessToken())
                                .map(accessToken -> ResponseEntity.ok(new LoginResponse(
                                                true,
                                                "Login successful",
                                                accessToken,
                                                "Bearer",
                                                JwtService.TOKEN_TTL_SECONDS)))
                                .orElseGet(() -> ResponseEntity.status(HttpStatus.UNAUTHORIZED)
                                                .body(new LoginResponse(
                                                                false,
                                                                "Invalid Facebook credentials",
                                                                null,
                                                                null,
                                                                null)));
        }

}
