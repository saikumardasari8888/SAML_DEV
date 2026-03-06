package com.development.saml.entity;

import jakarta.persistence.*;
import lombok.*;

@Entity
@Table(name = "user_attributes")
@Getter @Setter
@NoArgsConstructor
@AllArgsConstructor
@Builder
public class UserAttribute {

    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    @ManyToOne(fetch = FetchType.LAZY)
    @JoinColumn(name = "user_id", nullable = false)
    private User user;

    // Sent as: new SAMLAttribute(attribute.getName(), attribute.getValue())
    @Column(nullable = false, length = 100)
    private String name;                        // e.g. "costCenter", "employeeId"

    @Column(nullable = false, length = 500)
    private String value;
}