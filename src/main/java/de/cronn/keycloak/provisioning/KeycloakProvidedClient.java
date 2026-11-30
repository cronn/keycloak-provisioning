package de.cronn.keycloak.provisioning;

/** Clients Keycloak creates in every realm itself. */
public enum KeycloakProvidedClient {
  /** The {@code account} client. */
  ACCOUNT("account"),
  /** The {@code account-console} client. */
  ACCOUNT_CONSOLE("account-console"),
  /** The {@code admin-cli} client. */
  ADMIN_CLI("admin-cli"),
  /** The {@code broker} client. */
  BROKER("broker"),
  /** The {@code realm-management} client. */
  REALM_MANAGEMENT("realm-management"),
  /** The {@code security-admin-console} client. */
  SECURITY_ADMIN_CONSOLE("security-admin-console"),
  ;

  private final String clientId;

  /**
   * Creates a constant.
   *
   * @param clientId the client's id in Keycloak
   */
  KeycloakProvidedClient(String clientId) {
    this.clientId = clientId;
  }

  /**
   * Returns the client's id in Keycloak.
   *
   * @return the client id
   */
  public String getClientId() {
    return clientId;
  }
}
