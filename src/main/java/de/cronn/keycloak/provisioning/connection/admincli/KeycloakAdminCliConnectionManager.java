package de.cronn.keycloak.provisioning.connection.admincli;

import de.cronn.keycloak.provisioning.KeycloakProvidedClient;
import de.cronn.keycloak.provisioning.ManagedNaming;
import de.cronn.keycloak.provisioning.connection.KeycloakConnectionManager;
import java.util.function.Consumer;
import org.jboss.resteasy.client.jaxrs.ResteasyClientBuilder;
import org.keycloak.OAuth2Constants;
import org.keycloak.admin.client.Keycloak;

/**
 * Connection to Keycloak that authenticates as the {@code admin-cli} client with the administrator
 * credentials.
 */
public final class KeycloakAdminCliConnectionManager extends KeycloakConnectionManager {

  private final Keycloak keycloak;

  /**
   * Connects as the {@code admin-cli} client with the administrator credentials, with standard
   * naming of managed objects.
   *
   * @param serverUrl the base URL of the Keycloak server
   * @param config the credentials to connect with
   */
  public KeycloakAdminCliConnectionManager(
      String serverUrl, KeycloakAdminCredentialsConfig config) {
    this(serverUrl, config, ManagedNaming.standard());
  }

  /**
   * Connects as the {@code admin-cli} client with the administrator credentials, with the given
   * naming of managed objects.
   *
   * @param serverUrl the base URL of the Keycloak server
   * @param config the credentials to connect with
   * @param clientNaming the naming of the objects this library manages
   */
  public KeycloakAdminCliConnectionManager(
      String serverUrl, KeycloakAdminCredentialsConfig config, ManagedNaming clientNaming) {
    this(serverUrl, config, clientNaming, httpClient -> {});
  }

  /**
   * Connects as the {@code admin-cli} client with the administrator credentials, letting the caller
   * customize the HTTP client.
   *
   * @param serverUrl the base URL of the Keycloak server
   * @param config the credentials to connect with
   * @param clientNaming the naming of the objects this library manages
   * @param httpClientCustomizer customizes the RESTEasy client builder before it is built
   */
  public KeycloakAdminCliConnectionManager(
      String serverUrl,
      KeycloakAdminCredentialsConfig config,
      ManagedNaming clientNaming,
      Consumer<ResteasyClientBuilder> httpClientCustomizer) {
    super(clientNaming);
    this.keycloak =
        getDefaultKeycloakBuilder(serverUrl, httpClientCustomizer)
            .grantType(OAuth2Constants.PASSWORD)
            .clientId(KeycloakProvidedClient.ADMIN_CLI.getClientId())
            .username(config.adminUsername())
            .password(config.adminPassword())
            .build();
    connect();
  }

  /** Returns the connected Keycloak admin client. */
  @Override
  public Keycloak getKeycloakClient() {
    return this.keycloak;
  }

  /** Closes the underlying Keycloak admin client. */
  @Override
  public void close() {
    this.keycloak.close();
  }
}
