package de.cronn.keycloak.provisioning.connection.admincli;

import org.apache.commons.lang3.Validate;

/**
 * Credentials of the Keycloak admin user used to log in through the admin CLI client.
 *
 * @param adminUsername the admin username, not blank
 * @param adminPassword the admin password, not blank
 */
public record KeycloakAdminCredentialsConfig(String adminUsername, String adminPassword) {

  /** Validates that both username and password are set. */
  public KeycloakAdminCredentialsConfig {
    Validate.notBlank(adminUsername);
    Validate.notBlank(adminPassword);
  }
}
