package com.development.saml.config;

import com.development.saml.model.SAMLConfiguration;
import com.development.saml.model.SAMLIdentityProvider;
//import com.development.saml.model.SAMLServiceProvider;
import com.development.saml.service.DefaultSAMLService;
import com.development.saml.service.SAMLService;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.security.crypto.factory.PasswordEncoderFactories;
import org.springframework.security.crypto.password.PasswordEncoder;


@Configuration
public class SAMLBeanConfig {

    @Value("${saml.idp.certificate}")  private String idpCertificate;
    @Value("${saml.idp.private-key}")  private String idpPrivateKey;
    @Value("${saml.idp.entity-id}")    private String idpEntityId;


    @Bean
    public SAMLService samlService() {
        SAMLIdentityProvider idp = new SAMLIdentityProvider(idpCertificate, idpPrivateKey, idpEntityId);
        SAMLConfiguration config = new SAMLConfiguration(idp, true, true);
        return new DefaultSAMLService(config);
    }

    @Bean
    public PasswordEncoder passwordEncoder() {
        return PasswordEncoderFactories.createDelegatingPasswordEncoder();
    }

}