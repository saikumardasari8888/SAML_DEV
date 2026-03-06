package com.development.saml.entity;


import jakarta.persistence.*;
import lombok.*;
import org.hibernate.annotations.CreationTimestamp;
import org.hibernate.annotations.UpdateTimestamp;

import java.time.LocalDateTime;
import java.util.ArrayList;
import java.util.List;

@Entity
@Table(name = "users")
@Getter @Setter
@NoArgsConstructor
@AllArgsConstructor
@Builder
public class User {

    // ------------------------------------------------------------------
    // Primary Key
    // ------------------------------------------------------------------
    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    // ------------------------------------------------------------------
    // Core credentials — used by CustomAuthenticationProvider.authenticate()
    // ------------------------------------------------------------------
    @Column(nullable = false, unique = true, length = 100)
    private String username;                    // login identifier

    @Column(nullable = false)
    private String passwordHash;                // BCrypt hashed password

    // ------------------------------------------------------------------
    // SAML NameID — sent as the subject in samlService.sendResponse()
    // Use email as NameID (NameIDType.PERSISTENT)
    // ------------------------------------------------------------------
    @Column(nullable = false, unique = true, length = 150)
    private String email;

    // ------------------------------------------------------------------
    // SAML Attributes — mapped in buildSAMLAttributes()
    // new SAMLAttribute("firstName", user.getFirstName()) etc.
    // ------------------------------------------------------------------
    @Column(length = 100)
    private String firstName;

    @Column(length = 100)
    private String lastName;

    @Column(length = 20)
    private String phoneNumber;

    @Column(length = 10)
    private String locale;                      // e.g. "en", "de" — sent as SAML attribute

    @Column(length = 255)
    private String department;                  // sent as SAML attribute

    @Column(length = 255)
    private String jobTitle;                    // sent as SAML attribute

    // ------------------------------------------------------------------
    // Account state — checked inside CustomAuthenticationProvider
    // Throw AuthenticationException if any of these block login
    // ------------------------------------------------------------------
    @Column(nullable = false)
    private boolean enabled = true;             // false → account disabled

    @Column(nullable = false)
    private boolean accountLocked = false;      // true → locked out

    @Column(nullable = false)
    private boolean credentialsExpired = false; // true → force password reset

    @Column(nullable = false)
    private boolean accountExpired = false;     // true → account past expiry date

    @Column
    private LocalDateTime accountExpiryDate;    // null = never expires

    // ------------------------------------------------------------------
    // Failed login tracking — used for lockout logic in auth provider
    // ------------------------------------------------------------------
    @Column(nullable = false)
    private int failedLoginAttempts = 0;        // increment on bad password

    @Column
    private LocalDateTime lastFailedLogin;      // timestamp of last failure

    @Column
    private LocalDateTime lockedUntil;          // null = permanently locked

    // ------------------------------------------------------------------
    // Session / SAML tracking
    // ------------------------------------------------------------------
    @Column
    private LocalDateTime lastLogin;            // update on every successful SSO

    @Column(length = 255)
    private String lastSamlRequestId;           // store authnRequest.getID() per login

    @Column(length = 255)
    private String lastSpEntityId;              // which SP last authenticated this user

    private boolean locked;

    // ------------------------------------------------------------------
    // Roles — sent as multi-value SAML attribute "role"
    // user.getRoles().forEach(r -> attrs.add(new SAMLAttribute("role", r.getName())))
    // ------------------------------------------------------------------
    @ManyToMany(fetch = FetchType.EAGER)
    @JoinTable(
            name = "user_roles",
            joinColumns        = @JoinColumn(name = "user_id"),
            inverseJoinColumns = @JoinColumn(name = "role_id")
    )
    @Builder.Default
    private List<Role> roles = new ArrayList<>();

    // ------------------------------------------------------------------
    // Extra dynamic attributes — sent as arbitrary SAML attributes
    // user.getAttributes().forEach(a -> attrs.add(new SAMLAttribute(a.getName(), a.getValue())))
    // ------------------------------------------------------------------
    @OneToMany(mappedBy = "user", cascade = CascadeType.ALL, orphanRemoval = true)
    @Builder.Default
    private List<UserAttribute> attributes = new ArrayList<>();

    // ------------------------------------------------------------------
    // Audit
    // ------------------------------------------------------------------
    @CreationTimestamp
    @Column(updatable = false)
    private LocalDateTime createdAt;

    @UpdateTimestamp
    private LocalDateTime updatedAt;

    // ------------------------------------------------------------------
    // Convenience helpers used inside CustomAuthenticationProvider
    // ------------------------------------------------------------------
    public boolean isLoginAllowed() {
        return enabled
                && !accountLocked
                && !credentialsExpired
                && !accountExpired
                && (accountExpiryDate == null || accountExpiryDate.isAfter(LocalDateTime.now()))
                && (lockedUntil == null || lockedUntil.isBefore(LocalDateTime.now()));
    }

    public String getFullName() {
        return firstName + " " + lastName;
    }

}