package de.cronn.keycloak.provisioning.connection.client;

import java.security.KeyFactory;
import java.security.KeyPairGenerator;
import java.security.KeyStore;
import java.security.NoSuchAlgorithmException;
import java.security.Provider;
import java.security.Signature;
import java.security.cert.CertPathBuilder;
import java.security.cert.CertStore;
import java.security.cert.CertificateFactory;
import java.security.cert.CollectionCertStoreParameters;
import java.security.spec.ECParameterSpec;
import javax.crypto.Cipher;
import javax.crypto.SecretKeyFactory;
import javax.net.ssl.SSLSocketFactory;
import org.keycloak.common.crypto.CertificateUtilsProvider;
import org.keycloak.common.crypto.CryptoProvider;
import org.keycloak.common.crypto.ECDSACryptoProvider;
import org.keycloak.common.crypto.PemUtilsProvider;
import org.keycloak.common.crypto.UserIdentityExtractorProvider;
import org.keycloak.common.util.KeystoreUtil.KeystoreFormat;

/**
 * Crypto provider for the DPoP proofs of the Keycloak admin client.
 *
 * <p>The admin client only needs RSA key pairs from a crypto provider. The JDK supplies them.
 * Keycloak also asks for a BouncyCastle provider, but only to log its name. Every other operation
 * throws, so a new need of the admin client fails loudly.
 *
 * <p>Keycloak's own keycloak-crypto-default is built for the server, and it pulls in keycloak-core.
 * keycloak-core contains different copies of the admin client's model classes.
 *
 * <p>Keycloak loads this class through {@link java.util.ServiceLoader}. Consumers do not use it
 * directly.
 */
public class JdkCryptoProvider implements CryptoProvider {

  /** Creates the provider. Keycloak calls this through {@link java.util.ServiceLoader}. */
  public JdkCryptoProvider() {}

  @Override
  public KeyPairGenerator getKeyPairGen(String algorithm) throws NoSuchAlgorithmException {
    return KeyPairGenerator.getInstance(algorithm);
  }

  /**
   * Returns the lowest order, so Keycloak prefers any other provider on the classpath, such as the
   * one in keycloak-crypto-default.
   */
  @Override
  public int order() {
    return 0;
  }

  /** Returns null, so Keycloak falls back to the JDK's default security provider. */
  @Override
  public Provider getBouncyCastleProvider() {
    return null;
  }

  @Override
  public <T> T getAlgorithmProvider(Class<T> clazz, String algorithm) {
    throw unsupported("getAlgorithmProvider");
  }

  @Override
  public CertificateUtilsProvider getCertificateUtils() {
    throw unsupported("getCertificateUtils");
  }

  @Override
  public PemUtilsProvider getPemUtils() {
    throw unsupported("getPemUtils");
  }

  @Override
  public <T> T getOCSPProver(Class<T> clazz) {
    throw unsupported("getOCSPProver");
  }

  @Override
  public UserIdentityExtractorProvider getIdentityExtractorProvider() {
    throw unsupported("getIdentityExtractorProvider");
  }

  @Override
  public ECDSACryptoProvider getEcdsaCryptoProvider() {
    throw unsupported("getEcdsaCryptoProvider");
  }

  @Override
  public ECParameterSpec createECParams(String curveName) {
    throw unsupported("createECParams");
  }

  @Override
  public KeyFactory getKeyFactory(String algorithm) {
    throw unsupported("getKeyFactory");
  }

  @Override
  public Cipher getAesCbcCipher() {
    throw unsupported("getAesCbcCipher");
  }

  @Override
  public Cipher getAesGcmCipher() {
    throw unsupported("getAesGcmCipher");
  }

  @Override
  public SecretKeyFactory getSecretKeyFact(String keyAlgorithm) {
    throw unsupported("getSecretKeyFact");
  }

  @Override
  public KeyStore getKeyStore(KeystoreFormat format) {
    throw unsupported("getKeyStore");
  }

  @Override
  public CertificateFactory getX509CertFactory() {
    throw unsupported("getX509CertFactory");
  }

  @Override
  public CertStore getCertStore(CollectionCertStoreParameters collectionCertStoreParameters) {
    throw unsupported("getCertStore");
  }

  @Override
  public CertPathBuilder getCertPathBuilder() {
    throw unsupported("getCertPathBuilder");
  }

  @Override
  public Signature getSignature(String sigAlgName) {
    throw unsupported("getSignature");
  }

  @Override
  public SSLSocketFactory wrapFactoryForTruststore(SSLSocketFactory delegate) {
    throw unsupported("wrapFactoryForTruststore");
  }

  private static UnsupportedOperationException unsupported(String operation) {
    return new UnsupportedOperationException(
        JdkCryptoProvider.class.getName()
            + " from keycloak-provisioning only supports the key pairs of DPoP proofs, not "
            + operation
            + ". Register a Keycloak CryptoProvider that supports it, with an order() above 0.");
  }
}
