package de.cronn.keycloak.provisioning;

/** When Keycloak demands HTTPS, as accepted by {@code RealmRepresentation#setSslRequired}. */
public enum SslRequired {
  /** HTTPS is required for all requests. */
  ALL("all"),
  /** HTTPS is required for all but private IP addresses. */
  EXTERNAL("external"),
  /** HTTPS is never required. */
  NONE("none");

  private final String keycloakValue;

  SslRequired(String keycloakValue) {
    this.keycloakValue = keycloakValue;
  }

  /**
   * Returns the value Keycloak expects for this setting.
   *
   * @return the Keycloak string value
   */
  public String getKeycloakValue() {
    return keycloakValue;
  }
}
