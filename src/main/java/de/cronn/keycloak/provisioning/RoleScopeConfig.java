package de.cronn.keycloak.provisioning;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import org.apache.commons.lang3.Validate;

/**
 * The full set of roles a managed client's tokens may carry, as far as the user holds them. The
 * client's own roles are always in scope and are not declared here.
 *
 * @param clientId has to carry the client prefix of the {@link ManagedNaming}
 * @param realmRoles names of the realm roles in scope
 * @param clientRoles role names by the client id of another client
 */
public record RoleScopeConfig(
    String clientId, List<String> realmRoles, Map<String, List<String>> clientRoles) {

  /**
   * Validates the scope and makes defensive, immutable copies of the collections; {@code null}
   * collections become empty.
   */
  public RoleScopeConfig {
    Validate.notBlank(clientId, "client id must not be blank");
    realmRoles = ConfigCollections.distinct(realmRoles);
    clientRoles = ConfigCollections.distinctValues(clientRoles);
  }

  boolean declaresAny() {
    return !realmRoles.isEmpty()
        || clientRoles.values().stream().anyMatch(names -> !names.isEmpty());
  }

  /**
   * Starts building the role scope of a client.
   *
   * @param clientId the id of the managed client
   * @return a new builder
   */
  public static Builder builder(String clientId) {
    return new Builder(clientId);
  }

  /** Builder for {@link RoleScopeConfig}. */
  public static final class Builder {

    private final String clientId;
    private final List<String> realmRoles = new ArrayList<>();
    private final Map<String, List<String>> clientRoles = new LinkedHashMap<>();

    private Builder(String clientId) {
      this.clientId = clientId;
    }

    /**
     * Adds realm roles to the scope.
     *
     * @param roleNames the realm role names
     * @return this builder
     */
    public Builder realmRoles(String... roleNames) {
      realmRoles.addAll(List.of(roleNames));
      return this;
    }

    /**
     * Adds client roles of another client to the scope.
     *
     * @param clientId the id of the client the roles belong to
     * @param roleNames the role names of that client
     * @return this builder
     */
    public Builder clientRoles(String clientId, String... roleNames) {
      clientRoles
          .computeIfAbsent(Objects.requireNonNull(clientId), id -> new ArrayList<>())
          .addAll(List.of(roleNames));
      return this;
    }

    /**
     * Builds the role scope.
     *
     * @return the role scope configuration
     */
    public RoleScopeConfig build() {
      return new RoleScopeConfig(clientId, realmRoles, clientRoles);
    }
  }
}
