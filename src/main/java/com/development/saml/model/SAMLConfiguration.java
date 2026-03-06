package com.development.saml.model;


import lombok.AllArgsConstructor;
import lombok.Getter;


@Getter
@AllArgsConstructor
public class SAMLConfiguration {

    private SAMLIdentityProvider identityProvider;
    private boolean requiresSignedAuthnRequest;
    private boolean requiresSignedResponse;

    public SAMLConfiguration(SAMLIdentityProvider identityProvider, boolean requiresSignedAuthnRequest) {
        this(identityProvider, requiresSignedAuthnRequest, true);
    }

}
