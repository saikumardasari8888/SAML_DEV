package com.development.saml.service;

import com.development.saml.crypto.KeyStoreLocator;
import com.development.saml.model.*;
import com.development.saml.parser.EncodingUtils;
import com.development.saml.parser.OpenSamlVelocityEngine;
import jakarta.servlet.http.HttpServletResponse;
import lombok.SneakyThrows;
import net.shibboleth.shared.resolver.CriteriaSet;
import net.shibboleth.shared.xml.SerializeSupport;
import net.shibboleth.shared.xml.impl.BasicParserPool;
import org.apache.commons.lang3.StringUtils;
import org.apache.commons.text.StringEscapeUtils;
import org.opensaml.core.config.ConfigurationService;
import org.opensaml.core.config.InitializationService;
import org.opensaml.core.criterion.EntityIdCriterion;
import org.opensaml.core.xml.XMLObject;
import org.opensaml.core.xml.config.XMLObjectProviderRegistry;
import org.opensaml.core.xml.config.XMLObjectProviderRegistrySupport;
import org.opensaml.core.xml.io.Marshaller;
import org.opensaml.core.xml.io.UnmarshallerFactory;
import org.opensaml.core.xml.schema.XSString;
import org.opensaml.core.xml.schema.impl.XSStringBuilder;
import org.opensaml.core.xml.util.XMLObjectSupport;
import org.opensaml.saml.common.SAMLVersion;
import org.opensaml.saml.common.SignableSAMLObject;
import org.opensaml.saml.common.xml.SAMLConstants;
import org.opensaml.saml.saml2.core.*;
import org.opensaml.saml.saml2.metadata.*;
import org.opensaml.saml.security.impl.SAMLSignatureProfileValidator;
import org.opensaml.security.credential.Credential;
import org.opensaml.security.credential.UsageType;
import org.opensaml.security.credential.impl.KeyStoreCredentialResolver;
import org.opensaml.security.criteria.UsageCriterion;
import org.opensaml.xmlsec.SignatureSigningParameters;
import org.opensaml.xmlsec.config.impl.DefaultSecurityConfigurationBootstrap;
import org.opensaml.xmlsec.keyinfo.KeyInfoGenerator;
import org.opensaml.xmlsec.keyinfo.NamedKeyInfoGeneratorManager;
import org.opensaml.xmlsec.keyinfo.impl.X509KeyInfoGeneratorFactory;
import org.opensaml.xmlsec.signature.Signature;
import org.opensaml.xmlsec.signature.support.*;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.w3c.dom.Document;
import org.w3c.dom.Element;

import javax.xml.namespace.QName;
import java.io.ByteArrayInputStream;
import java.io.StringWriter;
import java.security.KeyStore;
import java.time.Duration;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.stream.Collectors;

import static java.lang.Boolean.FALSE;
import static java.lang.Boolean.TRUE;
import static java.nio.charset.StandardCharsets.UTF_8;
import static org.opensaml.saml.common.xml.SAMLConstants.SAML20P_NS;


public class DefaultSAMLService implements SAMLService {

    static {
        java.security.Security.addProvider(
                new org.bouncycastle.jce.provider.BouncyCastleProvider()
        );
    }

    public static final String authnContextClassRefPassword = AuthnContext.PASSWORD_AUTHN_CTX;
    public static final String authnContextClassRefUnspecified = AuthnContext.UNSPECIFIED_AUTHN_CTX;

    private static final Logger LOG = LoggerFactory.getLogger(DefaultSAMLService.class);
    private final Map<String, SAMLServiceProvider> serviceProviders = new HashMap<>();

    private final OpenSamlVelocityEngine velocityEngine = new OpenSamlVelocityEngine();
    private final SAMLSignatureProfileValidator samlSignatureProfileValidator = new SAMLSignatureProfileValidator();
    private final BasicParserPool parserPool;
    private final SAMLConfiguration configuration;
    private final Duration skewTime = Duration.ofMinutes(5);
    private final Credential signingCredential;

    @SneakyThrows
    public DefaultSAMLService(SAMLConfiguration configuration) {
        SAMLIdentityProvider identityProvider = configuration.getIdentityProvider();
        String entityId = identityProvider.getEntityId();
        String secret = "secret";
        KeyStore keyStore = KeyStoreLocator.createKeyStore(entityId, identityProvider.getCertificate(), identityProvider.getPrivateKey(), secret);
        KeyStoreCredentialResolver resolver = new KeyStoreCredentialResolver(keyStore, Map.of(entityId, secret), UsageType.SIGNING);
        this.signingCredential = resolver.resolveSingle(new CriteriaSet(new EntityIdCriterion(entityId), new UsageCriterion(UsageType.SIGNING)));
        this.parserPool = new BasicParserPool();
        this.configuration = configuration;
        bootstrap();

//        //Prevent null-pointer when the SP is down, will lazily retry when actually using this SP
//        configuration.getServiceProviders()
//                .forEach(serviceProvider -> this.serviceProviders.put(
//                        serviceProvider.getEntityId(),
//                        this.resolveSigningCredential(serviceProvider)));
    }

    @SneakyThrows
    private void bootstrap() {
        parserPool.setMaxPoolSize(50);
        parserPool.setCoalescing(true);
        parserPool.setExpandEntityReferences(false);
        parserPool.setIgnoreComments(true);
        parserPool.setIgnoreElementContentWhitespace(true);
        parserPool.setNamespaceAware(true);
        parserPool.setSchema(null);
        parserPool.setDTDValidating(false);
        parserPool.setXincludeAware(false);

        Map<String, Object> builderAttributes = new HashMap<>();
        parserPool.setBuilderAttributes(builderAttributes);

        Map<String, Boolean> parserBuilderFeatures = getParserBuilderFeatures();
        parserPool.setBuilderFeatures(parserBuilderFeatures);

        parserPool.initialize();

        InitializationService.initialize();

        synchronized (ConfigurationService.class) {
            XMLObjectProviderRegistry registry = ConfigurationService.get(XMLObjectProviderRegistry.class);
            registry.setParserPool(parserPool);
        }
    }

    private UnmarshallerFactory getUnmarshallerFactory() {
        return XMLObjectProviderRegistrySupport.getUnmarshallerFactory();
    }

    private static Map<String, Boolean> getParserBuilderFeatures() {
        Map<String, Boolean> parserBuilderFeatures = new HashMap<>();
        parserBuilderFeatures.put("http://apache.org/xml/features/disallow-doctype-decl", TRUE);
        parserBuilderFeatures.put("http://javax.xml.XMLConstants/feature/secure-processing", TRUE);
        parserBuilderFeatures.put("http://xml.org/sax/features/external-general-entities", FALSE);
        parserBuilderFeatures.put("http://apache.org/xml/features/validation/schema/normalized-value", FALSE);
        parserBuilderFeatures.put("http://xml.org/sax/features/external-parameter-entities", FALSE);
        parserBuilderFeatures.put("http://apache.org/xml/features/dom/defer-node-expansion", FALSE);
        return parserBuilderFeatures;
    }

    @SneakyThrows
    private void validateSignature(SignableSAMLObject target, Credential credential, boolean signatureRequired) {
        Signature signature = target.getSignature();
        if (signature == null) {
            if (signatureRequired) {
                throw new SignatureException("Signature element not found.");
            }
        } else {
            //The docs state that implementations of SignaturePrevalidator do NOT perform the actual cryptographic validation of the signature against key material.
            this.samlSignatureProfileValidator.validate(signature);
            //For the actual cryptographic validation.
            SignatureValidator.validate(signature, credential);
        }
    }


    @SneakyThrows
    private XMLObject parseXMLObject(String xml, boolean encoded, boolean deflated) {
        if (encoded) {
            xml = EncodingUtils.samlDecode(xml, deflated);
        }
        Document document = this.parserPool.parse(new ByteArrayInputStream(xml.getBytes()));
        Element element = document.getDocumentElement();
        return getUnmarshallerFactory().getUnmarshaller(element).unmarshall(element);
    }

    @Override
    @SneakyThrows
    public Response parseResponse(String xml) {
        Response response = (Response) parseXMLObject(xml, true, false);
        this.validateSignature(response, this.signingCredential, this.configuration.isRequiresSignedResponse());
        return response;
    }

    @Override
    public AuthnRequest parseAuthnRequest(String xml, boolean encoded, boolean deflated) {
        return null;
    }

    private KeyInfoGenerator getKeyInfoGenerator(Credential credential) {
        NamedKeyInfoGeneratorManager manager = DefaultSecurityConfigurationBootstrap
                .buildBasicKeyInfoGeneratorManager();
        return manager.getDefaultManager().getFactory(credential).newInstance();
    }

    @SneakyThrows
    protected void signObject(SignableSAMLObject signable, Credential credential) {
        Signature signature = buildSAMLObject(Signature.class);
        signable.setSignature(signature);
        SignatureSigningParameters signingParameters = new SignatureSigningParameters();
        signingParameters.setSigningCredential(credential);
        signingParameters.setKeyInfoGenerator(getKeyInfoGenerator(credential));
        signingParameters.setSignatureAlgorithm(SignatureConstants.ALGO_ID_SIGNATURE_RSA_SHA256);
        signingParameters.setSignatureCanonicalizationAlgorithm(SignatureConstants.ALGO_ID_C14N_EXCL_OMIT_COMMENTS);
        signingParameters.setSignatureReferenceDigestMethod(SignatureConstants.ALGO_ID_DIGEST_SHA256);
        SignatureSupport.prepareSignatureParams(signature, signingParameters);
        Marshaller marshaller = XMLObjectProviderRegistrySupport.getMarshallerFactory().getMarshaller(signable);
        marshaller.marshall(signable);
        Signer.signObject(signature);
    }

    @SneakyThrows
    @SuppressWarnings("unchecked")
    private <T extends XMLObject> T buildSAMLObject(final Class<T> clazz) {
        QName defaultElementName = (QName) clazz.getDeclaredField("DEFAULT_ELEMENT_NAME").get(null);
        return (T) XMLObjectProviderRegistrySupport.getBuilderFactory().getBuilder(defaultElementName).buildObject(defaultElementName);
    }

    @SneakyThrows
    @Override
    public void sendResponse(String spEntityID, String inResponseTo, String nameId, SAMLStatus status, String relayState, String optionalMessage, String authnContextClassRefValue, List<SAMLAttribute> samlAttributes, HttpServletResponse servletResponse) {

        Instant now = Instant.now();
        Instant notOnOrAfter = now.plus(skewTime);
        Instant notBefore = now.minus(skewTime);
        Response response = buildSAMLObject(Response.class);
        response.setID("RP" + UUID.randomUUID());
        response.setInResponseTo(inResponseTo);
        response.setIssueInstant(now);
        Issuer issuer = buildSAMLObject(Issuer.class);
        String idpEntityID = this.configuration.getIdentityProvider().getEntityId();
        issuer.setValue(idpEntityID);
        issuer.setFormat(NameIDType.ENTITY);
        response.setIssuer(issuer);
        response.setVersion(SAMLVersion.VERSION_20);
        Status newStatus = buildSAMLObject(Status.class);
        StatusCode statusCode = buildSAMLObject(StatusCode.class);
        if (status.equals(SAMLStatus.NO_AUTHN_CONTEXT)) {
            statusCode.setValue(StatusCode.RESPONDER);
            StatusCode innerStatusCode = buildSAMLObject(StatusCode.class);
            innerStatusCode.setValue(SAMLStatus.NO_AUTHN_CONTEXT.getStatus());
            statusCode.setStatusCode(innerStatusCode);
        } else {
            statusCode.setValue(status.getStatus());
        }
        newStatus.setStatusCode(statusCode);
        if (StringUtils.isNotEmpty(optionalMessage)) {
            StatusMessage statusMessage = buildSAMLObject(StatusMessage.class);
            statusMessage.setValue(optionalMessage);
            newStatus.setStatusMessage(statusMessage);
            StatusDetail statusDetail = buildSAMLObject(StatusDetail.class);
            XSStringBuilder stringBuilder = (XSStringBuilder) XMLObjectProviderRegistrySupport.getBuilderFactory().getBuilder(XSString.TYPE_NAME);
            XSString stringValue = stringBuilder.buildObject(AttributeValue.DEFAULT_ELEMENT_NAME, XSString.TYPE_NAME);
            stringValue.setValue(optionalMessage);
            statusDetail.getUnknownXMLObjects().add(stringValue);
            newStatus.setStatusDetail(statusDetail);
        }
        response.setStatus(newStatus);
        if (status.equals(SAMLStatus.SUCCESS)) {
            Assertion assertion = buildSAMLObject(Assertion.class);
            Issuer newIssuer = buildSAMLObject(Issuer.class);
            newIssuer.setValue(idpEntityID);
            newIssuer.setFormat(NameIDType.ENTITY);
            assertion.setIssuer(newIssuer);
            assertion.setID("A" + UUID.randomUUID());
            assertion.setIssueInstant(now);
            assertion.setVersion(SAMLVersion.VERSION_20);
            Subject subject = buildSAMLObject(Subject.class);
            NameID nameID = buildSAMLObject(NameID.class);
            nameID.setValue(nameId);
            nameID.setFormat(NameIDType.PERSISTENT);
            subject.setNameID(nameID);
            SubjectConfirmation subjectConfirmation = buildSAMLObject(SubjectConfirmation.class);
            subjectConfirmation.setMethod(SubjectConfirmation.METHOD_BEARER);
            SubjectConfirmationData subjectConfirmationData = buildSAMLObject(SubjectConfirmationData.class);
            subjectConfirmationData.setInResponseTo(inResponseTo);
            subjectConfirmationData.setNotOnOrAfter(notOnOrAfter);
            subjectConfirmationData.setNotBefore(notBefore);
            subjectConfirmation.setSubjectConfirmationData(subjectConfirmationData);
            subject.getSubjectConfirmations().add(subjectConfirmation);
            assertion.setSubject(subject);
            Conditions conditions = buildSAMLObject(Conditions.class);
            conditions.setNotBefore(notBefore);
            conditions.setNotOnOrAfter(notOnOrAfter);
            AudienceRestriction audienceRestriction = buildSAMLObject(AudienceRestriction.class);
            Audience audience = buildSAMLObject(Audience.class);
            audience.setURI(spEntityID);
            audienceRestriction.getAudiences().add(audience);
            conditions.getAudienceRestrictions().add(audienceRestriction);
            assertion.setConditions(conditions);
            AuthnStatement authnStatement = buildSAMLObject(AuthnStatement.class);
            authnStatement.setAuthnInstant(now);
            authnStatement.setSessionIndex("IDX" + UUID.randomUUID());
            authnStatement.setSessionNotOnOrAfter(notOnOrAfter);
            AuthnContext authnContext = buildSAMLObject(AuthnContext.class);
            AuthnContextClassRef authnContextClassRef = buildSAMLObject(AuthnContextClassRef.class);
            authnContextClassRef.setURI(authnContextClassRefValue);
            authnContext.setAuthnContextClassRef(authnContextClassRef);
            AuthenticatingAuthority authenticatingAuthority = buildSAMLObject(AuthenticatingAuthority.class);
            authenticatingAuthority.setURI(idpEntityID);
            authnContext.getAuthenticatingAuthorities().add(authenticatingAuthority);
            authnStatement.setAuthnContext(authnContext);
            assertion.getAuthnStatements().add(authnStatement);
            AttributeStatement attributeStatement = buildSAMLObject(AttributeStatement.class);
            List<Attribute> attributes = attributeStatement.getAttributes();
            Map<String, List<SAMLAttribute>> groupedSAMLAttributes = samlAttributes.stream().collect(Collectors.groupingBy(SAMLAttribute::getName));
            XSStringBuilder stringBuilder = (XSStringBuilder) XMLObjectProviderRegistrySupport.getBuilderFactory().getBuilder(XSString.TYPE_NAME);
            groupedSAMLAttributes.forEach((name, values) -> {
                Attribute attribute = buildSAMLObject(Attribute.class);
                attribute.setName(name);
                attribute.setNameFormat(Attribute.URI_REFERENCE);
                attribute.getAttributeValues().addAll(values.stream().map(value -> {
                    XSString stringValue = stringBuilder.buildObject(AttributeValue.DEFAULT_ELEMENT_NAME, XSString.TYPE_NAME);
                    stringValue.setValue(value.getValue());
                    return stringValue;
                }).toList());
                attributes.add(attribute);
            });
            assertion.getAttributeStatements().add(attributeStatement);

            this.signObject(assertion, this.signingCredential);
            response.getAssertions().add(assertion);
        }
        this.signObject(response, this.signingCredential);
        Element element = XMLObjectSupport.marshall(response);
        String samlResponse = SerializeSupport.nodeToString(element);
        Map<String, Object> model = new HashMap<>();
        String encoded = EncodingUtils.samlEncode(samlResponse);
        model.put("SAMLResponse", encoded);
        if (StringUtils.isNotEmpty(relayState)) {
            model.put("RelayState", EncodingUtils.toISO8859_1(StringEscapeUtils.escapeHtml4(relayState)));
        }
        servletResponse.setContentType("text/html");
        servletResponse.setCharacterEncoding(UTF_8.name());
        servletResponse.setHeader("Cache-Control", "no-cache, no-store, max-age=0, must-revalidate");
        servletResponse.setHeader("Pragma", "no-cache");
        servletResponse.setHeader("Expires", "0");
        StringWriter out = new StringWriter();
        velocityEngine.process(model, out);
        servletResponse.getWriter().write(out.toString());
    }

    @SneakyThrows
    @Override
    public String metaData(String singleSignOnServiceURI) {
        EntityDescriptor entityDescriptor = buildSAMLObject(EntityDescriptor.class);
        entityDescriptor.setEntityID(this.configuration.getIdentityProvider().getEntityId());
        entityDescriptor.setID("M" + UUID.randomUUID());
        entityDescriptor.setValidUntil(Instant.now().plus(10 * 365, ChronoUnit.DAYS));
        IDPSSODescriptor idpssoDescriptor = buildSAMLObject(IDPSSODescriptor.class);
        for (String format : List.of(NameIDType.EMAIL, NameIDType.PERSISTENT, NameIDType.TRANSIENT)) {
            NameIDFormat nameIDFormat = buildSAMLObject(NameIDFormat.class);
            nameIDFormat.setURI(format);
            idpssoDescriptor.getNameIDFormats().add(nameIDFormat);
        }
        idpssoDescriptor.addSupportedProtocol(SAML20P_NS);
        for (String binding : List.of(SAMLConstants.SAML2_REDIRECT_BINDING_URI, SAMLConstants.SAML2_POST_BINDING_URI)) {
            SingleSignOnService ssoService = buildSAMLObject(SingleSignOnService.class);
            ssoService.setLocation(singleSignOnServiceURI);
            ssoService.setBinding(binding);
            idpssoDescriptor.getSingleSignOnServices().add(ssoService);
        }
        X509KeyInfoGeneratorFactory keyInfoGeneratorFactory = new X509KeyInfoGeneratorFactory();
        keyInfoGeneratorFactory.setEmitEntityCertificate(true);
        KeyInfoGenerator keyInfoGenerator = keyInfoGeneratorFactory.newInstance();
        KeyDescriptor keyDescriptor = buildSAMLObject(KeyDescriptor.class);
        keyDescriptor.setUse(UsageType.SIGNING);
        keyDescriptor.setKeyInfo(keyInfoGenerator.generate(this.signingCredential));
        idpssoDescriptor.getKeyDescriptors().add(keyDescriptor);
        entityDescriptor.getRoleDescriptors().add(idpssoDescriptor);
        this.signObject(entityDescriptor, this.signingCredential);
        Element element = XMLObjectSupport.marshall(entityDescriptor);
        return SerializeSupport.nodeToString(element);
    }
}
