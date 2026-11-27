package de.cronn.keycloak.provisioning;

import de.cronn.keycloak.provisioning.ManagedNaming.ManagedEntity;
import org.keycloak.representations.idm.ClientRepresentation;

/**
 * The roles something provisioned may refer to — as the composite of a managed role, or mapped to a
 * managed user, group or client scope: those every provisioning run leaves in place. These are the
 * managed roles of the realm and of managed clients, and Keycloak's own roles of the realm, of its
 * own clients and of managed clients. Any other role could be deleted or renamed on demand or by
 * hand, taking the reference with it, and the next run would fail on it.
 */
final class RolesKeptByProvisioning {

  private final ManagedNaming naming;
  private final KeycloakProvidedRoles keycloakProvidedRoles;

  RolesKeptByProvisioning(RealmManager realmManager) {
    this.naming = realmManager.naming();
    this.keycloakProvidedRoles = new KeycloakProvidedRoles(realmManager);
  }

  /**
   * @param declaration what refers to the role, as error messages put it, e.g. {@code "User 'jane'
   *     declares realm role 'reader'"}
   * @param client the client of a client role, {@code null} for a realm role
   */
  void assertKept(String declaration, RoleRef ref, ClientRepresentation client) {
    if (!isKept(ref, client)) {
      throw new KeycloakException(
          declaration
              + ", which provisioning does not keep: only managed roles and Keycloak's own roles"
              + " of the realm, of its own clients and of managed clients can be referred to");
    }
  }

  private boolean isKept(RoleRef ref, ClientRepresentation client) {
    boolean keptContainer = client == null || naming.isManaged(client);
    if (keptContainer && naming.isManaged(ManagedEntity.ROLE, ref.name())) {
      return true;
    }
    return keycloakProvidedRoles.isKeycloakProvided(ref, client)
        && (keptContainer || KeycloakProvidedRoles.isKeycloakProvided(client));
  }
}
