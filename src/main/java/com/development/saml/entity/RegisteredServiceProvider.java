package com.development.saml.entity;

import jakarta.persistence.*;
import lombok.*;
import org.hibernate.annotations.CreationTimestamp;
import org.hibernate.annotations.UpdateTimestamp;

import java.time.LocalDateTime;

@Entity
@Table(name = "registered_service_providers")
@Getter @Setter
@NoArgsConstructor
@AllArgsConstructor
@Builder
public class RegisteredServiceProvider {

    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    // Maps to SAMLServiceProvider.entityId
    @Column(nullable = false, unique = true, length = 255)
    private String entityId;

    // Maps to SAMLServiceProvider.metaDataUrl
    // samlService.resolveSigningCredential() fetches this URL to get ACS + certificate
    @Column(nullable = false, length = 500)
    private String metaDataUrl;

    // Maps to SAMLServiceProvider.acsLocation (resolved from metadata)
    @Column(length = 500)
    private String acsLocation;

    // Human-readable display name (shown on login page: "Login to <spName>")
    @Column(length = 255)
    private String displayName;

    // Whether this SP requires the AuthnRequest to be signed
    // Maps to SAMLConfiguration.requiresSignedAuthnRequest
    @Column(nullable = false)
    private boolean requiresSignedAuthnRequest = true;

    // Whether this SP requires the Response to be signed
    // Maps to SAMLConfiguration.requiresSignedResponse
    @Column(nullable = false)
    private boolean requiresSignedResponse = true;

    // Active / inactive flag — inactive SPs are rejected at /saml/idp/sso
    @Column(nullable = false)
    private boolean active = true;

    // Last time resolveSigningCredential() successfully refreshed this SP
    @Column
    private LocalDateTime lastMetadataRefresh;

    @CreationTimestamp
    @Column(updatable = false)
    private LocalDateTime createdAt;

    @UpdateTimestamp
    private LocalDateTime updatedAt;
}
