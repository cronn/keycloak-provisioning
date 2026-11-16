package de.cronn.keycloak.provisioning;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import org.apache.commons.lang3.Validate;

/**
 * A realm or client role, as the full desired state of that role.
 *
 * <p>Modelled here rather than as Keycloak's {@code RoleRepresentation}, whose {@code composites}
 * an update ignores. Whether the role is a realm or a client role is decided by where it is
 * declared in {@link RealmManager#provisionManagedRoles(List, Map)}.
 *
 * @param name has to carry the role prefix of the {@link ManagedNaming}
 * @param description {@code null} means none
 * @param realmComposites names of the realm roles this one includes, managed or not
 * @param clientComposites names of the client roles this one includes, by client id
 */
public record RoleConfig(
    String name,
    String description,
    Map<String, List<String>> attributes,
    List<String> realmComposites,
    Map<String, List<String>> clientComposites) {

  public RoleConfig {
    Validate.notBlank(name, "role name must not be blank");
    attributes = ConfigCollections.copyOf(attributes);
    realmComposites = ConfigCollections.distinct(realmComposites);
    clientComposites = ConfigCollections.distinctValues(clientComposites);
  }

  public static Builder builder(String name) {
    return new Builder(name);
  }

  public static final class Builder {

    private final String name;
    private String description;
    private final Map<String, List<String>> attributes = new LinkedHashMap<>();
    private final List<String> realmComposites = new ArrayList<>();
    private final Map<String, List<String>> clientComposites = new LinkedHashMap<>();

    private Builder(String name) {
      this.name = name;
    }

    public Builder description(String description) {
      this.description = description;
      return this;
    }

    public Builder attribute(String key, String... values) {
      attributes.put(Objects.requireNonNull(key), List.of(values));
      return this;
    }

    public Builder realmComposites(String... roleNames) {
      realmComposites.addAll(List.of(roleNames));
      return this;
    }

    public Builder clientComposites(String clientId, String... roleNames) {
      clientComposites
          .computeIfAbsent(Objects.requireNonNull(clientId), id -> new ArrayList<>())
          .addAll(List.of(roleNames));
      return this;
    }

    public RoleConfig build() {
      return new RoleConfig(name, description, attributes, realmComposites, clientComposites);
    }
  }
}
