package de.cronn.keycloak.provisioning;

import java.util.Collections;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;

/**
 * A realm role, or a role of the client with this client id.
 *
 * @param clientId {@code null} for a realm role
 */
record RoleRef(String clientId, String name) {

  static RoleRef realm(String name) {
    return new RoleRef(null, name);
  }

  static RoleRef client(String clientId, String name) {
    return new RoleRef(Objects.requireNonNull(clientId), name);
  }

  /** The realm and client roles as the public configuration declares them, in that order. */
  static Set<RoleRef> of(List<String> realmRoles, Map<String, List<String>> clientRoles) {
    Set<RoleRef> refs = new LinkedHashSet<>();
    realmRoles.forEach(name -> refs.add(realm(name)));
    clientRoles.forEach(
        (clientId, names) -> names.forEach(name -> refs.add(client(clientId, name))));
    return Collections.unmodifiableSet(refs);
  }

  boolean isClientRole() {
    return clientId != null;
  }

  /** Unambiguous, unlike the display form: a realm role's name may itself contain a colon. */
  String key() {
    return (clientId == null ? "" : clientId) + "\n" + name;
  }

  @Override
  public String toString() {
    return clientId == null ? name : clientId + ":" + name;
  }
}
