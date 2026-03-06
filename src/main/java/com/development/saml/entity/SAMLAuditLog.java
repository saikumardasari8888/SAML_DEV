package com.development.saml.entity;

import com.development.saml.model.SAMLStatus;
import jakarta.persistence.*;
import lombok.*;
import org.hibernate.annotations.CreationTimestamp;

import java.time.LocalDateTime;

@Entity
@Table(name = "saml_audit_log")
@Getter @Setter
@NoArgsConstructor
@AllArgsConstructor
@Builder
public class SAMLAuditLog {

    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    // The AuthnRequest ID — from authnRequest.getID()
    @Column(length = 255)
    private String samlRequestId;

    // SP that initiated the request — from authnRequest.getIssuer().getValue()
    @Column(length = 255)
    private String spEntityId;

    // User who attempted login — null on failure before username is known
    @Column(length = 150)
    private String username;

    // SUCCESS or NO_AUTHN_CONTEXT — mirrors SAMLStatus enum
    @Enumerated(EnumType.STRING)
    @Column(nullable = false, length = 30)
    private SAMLStatus status;

    // Failure reason — populated from AuthenticationException.getMessage()
    @Column(length = 500)
    private String failureReason;

    // NameID sent in the assertion — user.getEmail() on success
    @Column(length = 150)
    private String nameId;

    // ACS URL the Response was sent to
    @Column(length = 500)
    private String acsLocation;

    // Client IP for security auditing
    @Column(length = 50)
    private String clientIp;

    @CreationTimestamp
    @Column(updatable = false)
    private LocalDateTime createdAt;
}