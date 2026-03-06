package com.development.saml.crypto;

import java.security.KeyStore;
import java.security.PrivateKey;
import java.security.cert.Certificate;

public class KeyStoreLocator {

    public static KeyStore createKeyStore(String name, String certificate, String privateKey, String pemPassPhrase) {
        try {
            KeyStore keyStore = KeyStore.getInstance("JKS");
            keyStore.load(null, pemPassPhrase.toCharArray());
            byte[] certBytes = X509Utilities.getDER(certificate);
            Certificate cert = X509Utilities.getCertificate(certBytes);
            keyStore.setCertificateEntry(name, cert);
            PrivateKey privateKeyObj = X509Utilities.readPrivateKey(privateKey);
            keyStore.setKeyEntry(name, privateKeyObj, pemPassPhrase.toCharArray(), new Certificate[]{cert});
            return keyStore;
        } catch (Exception e) {
            throw new RuntimeException(e);
        }
    }
}
