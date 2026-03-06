package com.development.saml.controller;

import com.development.saml.config.CustomAuthenticationProvider;
import com.development.saml.model.AuthenticatedUser;
import com.development.saml.model.SAMLAttribute;
import com.development.saml.model.SAMLStatus;
import com.development.saml.service.DefaultSAMLService;
import com.development.saml.service.SAMLService;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import lombok.Data;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.opensaml.saml.saml2.core.AuthnRequest;
import org.springframework.http.MediaType;
import org.springframework.stereotype.Controller;
import org.springframework.ui.Model;
import org.springframework.web.bind.annotation.*;


import java.util.ArrayList;
import java.util.List;

@Slf4j
@Controller
@RequestMapping("/saml/idp")
@RequiredArgsConstructor
public class SAMLIdPController {

    private final SAMLService samlService;
    private final CustomAuthenticationProvider authProvider;

    @GetMapping("/sso")
    public String receiveSSOAndShowLogin(@RequestParam("SAMLRequest") String samlRequest, @RequestParam(value = "RelayState", required = false) String relayState, HttpServletRequest request, Model model) {
        AuthnRequest authnRequest = samlService.parseAuthnRequest(samlRequest, true, true);
        log.info("AuthnRequest received from SP={}, requestId={}", authnRequest.getIssuer().getValue(), authnRequest.getID());
        request.getSession().setAttribute("samlRequestId", authnRequest.getID());
        request.getSession().setAttribute("samlSpEntityId", authnRequest.getIssuer().getValue());
        request.getSession().setAttribute("samlRelayState", relayState);
        request.getSession().setAttribute("forceAuthn", authnRequest.isForceAuthn());
        model.addAttribute("loginRequest", new LoginRequest());
        model.addAttribute("spName", authnRequest.getIssuer().getValue());
        return "saml-login";
    }

    @PostMapping("/sso/login")
    public void processLogin(@ModelAttribute LoginRequest loginRequest, HttpServletRequest request,
                             HttpServletResponse response) throws Exception {
        String inResponseTo = (String) request.getSession().getAttribute("samlRequestId");
        String spEntityId = (String) request.getSession().getAttribute("samlSpEntityId");
        String relayState = (String) request.getSession().getAttribute("samlRelayState");
        try {
            AuthenticatedUser user = authProvider.authenticate(loginRequest.getUsername(), loginRequest.getPassword());
            log.info("Authentication SUCCESS for user={}, sp={}", user.getUsername(), spEntityId);
            List<SAMLAttribute> samlAttributes = buildSAMLAttributes(user);
            samlService.sendResponse(spEntityId, inResponseTo, user.getEmail(), SAMLStatus.SUCCESS, relayState, null, DefaultSAMLService.authnContextClassRefPassword, samlAttributes, response);
        } catch (Throwable ex) {
            log.warn("Authentication FAILED for user={}, reason={}", loginRequest.getUsername(), ex.getMessage());
            samlService.sendResponse(spEntityId, inResponseTo, null, SAMLStatus.NO_AUTHN_CONTEXT, relayState, ex.getMessage(), DefaultSAMLService.authnContextClassRefUnspecified, List.of(), response);
        }
    }

    @GetMapping(value = "/metadata", produces = MediaType.APPLICATION_XML_VALUE)
    @ResponseBody
    public String idpMetadata(@RequestParam(value = "ssoUrl", defaultValue = "https://your-idp.example.com/saml/idp/sso") String ssoUrl,
                              @RequestParam(value = "name", defaultValue = "My Custom IdP") String name,
                              @RequestParam(value = "description", defaultValue = "My Custom Identity Provider") String description,
                              @RequestParam(value = "logoUri", defaultValue = "https://your-idp.example.com/logo.png") String logoUri) {
        return samlService.metaData(ssoUrl);
    }

    private List<SAMLAttribute> buildSAMLAttributes(AuthenticatedUser user) {
        List<SAMLAttribute> attrs = new ArrayList<>();
        attrs.add(new SAMLAttribute("email", user.getEmail()));
        attrs.add(new SAMLAttribute("firstName", user.getFirstName()));
        attrs.add(new SAMLAttribute("lastName", user.getLastName()));
        attrs.add(new SAMLAttribute("username", user.getUsername()));
        if (user.getRoles() != null) {
            user.getRoles().forEach(role -> attrs.add(new SAMLAttribute("role", role.getName())));
        }
        if (user.getExtraAttributes() != null) {
            user.getExtraAttributes().forEach((k, v) -> attrs.add(new SAMLAttribute(k, v)));
        }
        return attrs;
    }


    @Data
    public static class LoginRequest {
        private String username;
        private String password;
    }
}