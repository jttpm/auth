package com.jettcodes.auth.dto;

import com.fasterxml.jackson.annotation.JsonInclude;

@JsonInclude(JsonInclude.Include.NON_NULL)
public record LoginResponse(
        boolean success,
        String message,
        String accessToken,
        String tokenType,
        Long expiresIn) {
}
