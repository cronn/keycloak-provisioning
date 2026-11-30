package de.cronn.keycloak.provisioning.connection.client;

import java.util.Objects;
import org.apache.commons.lang3.Validate;

/**
 * The client this library authenticates as. It is created once at bootstrap and is not part of any
 * realm's desired state, so provisioning never deletes it: the connection exempts this id from the
 * deletion fence, which leaves a consumer free to name it by its own convention even when that
 * convention carries the managed prefix.
 *
 * @param clientId the client id
 * @param secret the client secret
 * @param name the client's display name
 * @param description the client's description
 * @param useDPoP whether the client uses DPoP-bound access tokens
 */
public record KeycloakProvisioningClientConfig(
    String clientId, String secret, String name, String description, boolean useDPoP) {

  private static final String DEFAULT_NAME = "keycloak-provisioning-client";
  private static final String DEFAULT_DESCRIPTION =
      "Used for provisioning and managing this keycloak instance.";

  /** Validates that client id and secret are not blank and the name is set. */
  public KeycloakProvisioningClientConfig {
    Validate.notBlank(clientId);
    Validate.notBlank(secret);
    Objects.requireNonNull(name);
  }

  /**
   * Creates a configuration without DPoP.
   *
   * @param clientId the client id
   * @param secret the client secret
   * @param name the client's display name
   * @param description the client's description
   */
  public KeycloakProvisioningClientConfig(
      String clientId, String secret, String name, String description) {
    this(clientId, secret, name, description, false);
  }

  /**
   * Creates a configuration with the default name and description, without DPoP.
   *
   * @param clientId the client id
   * @param secret the client secret
   */
  public KeycloakProvisioningClientConfig(String clientId, String secret) {
    this(clientId, secret, DEFAULT_NAME, DEFAULT_DESCRIPTION, false);
  }

  /**
   * {@code clientId} and {@code secret} are required; everything else has a default.
   *
   * @param clientId the client id of the provisioning client
   * @param secret the client secret
   * @return a new builder
   * @see Builder#useDPoP(boolean)
   */
  public static Builder builder(String clientId, String secret) {
    return new Builder(clientId, secret);
  }

  /** Builder for {@link KeycloakProvisioningClientConfig}. */
  public static final class Builder {

    private final String clientId;
    private final String secret;
    private String name = DEFAULT_NAME;
    private String description = DEFAULT_DESCRIPTION;
    private boolean useDPoP;

    private Builder(String clientId, String secret) {
      this.clientId = clientId;
      this.secret = secret;
    }

    /**
     * Sets the client's display name.
     *
     * @param name the display name
     * @return this builder
     */
    public Builder name(String name) {
      this.name = name;
      return this;
    }

    /**
     * Sets the client's description.
     *
     * @param description the description
     * @return this builder
     */
    public Builder description(String description) {
      this.description = description;
      return this;
    }

    /**
     * Requests DPoP-bound tokens for the provisioning client's own connection and registers the
     * client with {@code dpop.bound.access.tokens=true}, so a stolen token cannot be replayed
     * without its key. Off by default.
     *
     * @param useDPoP whether to use DPoP-bound tokens
     * @return this builder
     */
    public Builder useDPoP(boolean useDPoP) {
      this.useDPoP = useDPoP;
      return this;
    }

    /**
     * Builds the configuration.
     *
     * @return the configuration
     */
    public KeycloakProvisioningClientConfig build() {
      return new KeycloakProvisioningClientConfig(clientId, secret, name, description, useDPoP);
    }
  }
}
