package com.development.saml.config;

import com.development.saml.entity.User;
import com.development.saml.error.AuthenticationException;
import com.development.saml.model.AuthenticatedUser;
import com.development.saml.repo.UserRepository;
import lombok.RequiredArgsConstructor;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;

@Service
@RequiredArgsConstructor
public class MyCustomAuthenticationProvider implements CustomAuthenticationProvider {

    private final UserRepository userRepository;
    private final PasswordEncoder passwordEncoder;

    @Override
    public AuthenticatedUser authenticate(String username, String password) {
        User user = userRepository.findByUsername(username)
                .orElseThrow(() -> new AuthenticationException("User not found: " + username));

        if (!passwordEncoder.matches(password, user.getPasswordHash())) {
            throw new AuthenticationException("Invalid password for: " + username);
        }

        if (user.isLocked()) {
            throw new AuthenticationException("Account locked: " + username);
        }

        AuthenticatedUser result = new AuthenticatedUser();
        result.setUsername(user.getUsername());
        result.setEmail(user.getEmail());
        result.setFirstName(user.getFirstName());
        result.setLastName(user.getLastName());
        result.setRoles(user.getRoles());
        return result;
    }
}
