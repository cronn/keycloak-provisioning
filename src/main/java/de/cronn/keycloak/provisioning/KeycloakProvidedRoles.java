package de.cronn.keycloak.provisioning;

import java.util.Arrays;
import java.util.Objects;
import java.util.Set;
import org.keycloak.representations.idm.ClientRepresentation;

/**
 * Recognizes the roles Keycloak creates itself: {@code offline_access}, {@code uma_authorization}
 * and the default role of every realm, {@code admin} and {@code create-realm} of master, {@code
 * uma_protection} of every client with authorization services, and every role of Keycloak's own
 * clients. Neither provisioning nor on-demand administration writes them.
 */
final class KeycloakProvidedRoles {

  /** Keycloak creates it in every client with authorization services enabled. */
  static final String UMA_PROTECTION = "uma_protection";

  static final Set<String> REALM_ROLES = Set.of("offline_access", "uma_authorization");

  static final Set<String> MASTER_REALM_ROLES = Set.of("admin", "create-realm");

  /** Keycloak marks its per-realm admin clients, e.g. {@code <realm>-realm} in master. */
  static final String REALM_CLIENT_ATTRIBUTE = "realm_client";

  private final RealmManager realmManager;

  /** Fixed for a realm's lifetime, so read once. */
  private volatile String defaultRoleName;

  KeycloakProvidedRoles(RealmManager realmManager) {
    this.realmManager = Objects.requireNonNull(realmManager);
  }

  /**
   * @param client the client of a client role, {@code null} for a realm role
   */
  boolean isKeycloakProvided(RoleRef ref, ClientRepresentation client) {
    if (ref.isClientRole()) {
      return UMA_PROTECTION.equals(ref.name()) || isKeycloakProvided(client);
    }
    if (REALM_ROLES.contains(ref.name())) {
      return true;
    }
    if ("master".equals(realmManager.getRealmName()) && MASTER_REALM_ROLES.contains(ref.name())) {
      return true;
    }
    return ref.name().equals(defaultRoleName());
  }

  static boolean isKeycloakProvided(ClientRepresentation client) {
    boolean isRealmClient =
        client.getAttributes() != null
            && "true".equals(client.getAttributes().get(REALM_CLIENT_ATTRIBUTE));
    return isRealmClient
        || Arrays.stream(KeycloakProvidedClient.values())
            .anyMatch(builtIn -> builtIn.getClientId().equals(client.getClientId()));
  }

  private String defaultRoleName() {
    if (defaultRoleName == null) {
      defaultRoleName =
          realmManager.getRealmResource().toRepresentation().getDefaultRole().getName();
    }
    return defaultRoleName;
  }
}
