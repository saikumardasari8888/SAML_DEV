package com.development.saml.model;

import com.development.saml.entity.Role;
import lombok.Data;
import java.util.List;
import java.util.Map;

@Data
public class AuthenticatedUser {
    private String username;
    private String email;
    private String firstName;
    private String lastName;
    private List<Role> roles;
    private Map<String, String> extraAttributes;
}