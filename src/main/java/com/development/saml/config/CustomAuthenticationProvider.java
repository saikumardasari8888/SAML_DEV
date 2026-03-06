package com.development.saml.config;

import com.development.saml.model.AuthenticatedUser;

public interface CustomAuthenticationProvider {
    AuthenticatedUser authenticate(String username, String password);
}
