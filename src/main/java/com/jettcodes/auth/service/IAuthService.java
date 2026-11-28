package com.jettcodes.auth.service;

import java.util.List;
import java.util.Optional;

import com.jettcodes.auth.entity.Auth;

public interface IAuthService {
    Auth signup(Auth auth);

    Optional<Auth> findById(long id);

    Optional<String> login(String email, String cdtl);

    List<Auth> findAll();
}
