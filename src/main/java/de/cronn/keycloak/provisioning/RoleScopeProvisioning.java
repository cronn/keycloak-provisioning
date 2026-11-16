package de.cronn.keycloak.provisioning;

import de.cronn.keycloak.provisioning.Change.Target;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import org.apache.commons.lang3.Validate;
import org.keycloak.representations.idm.ClientRepresentation;

/**
 * Provisions the role scopes of the managed clients. Every declared role is resolved before the
 * first write, so an unknown one leaves every scope as it was.
 */
final class RoleScopeProvisioning {

  private final RealmManager realmManager;
  private final ManagedNaming naming;
  private final Changes changes;

  RoleScopeProvisioning(RealmManager realmManager, Changes changes) {
    this.realmManager = realmManager;
    this.naming = realmManager.naming();
    this.changes = changes;
  }

  ProvisioningResult provision(List<RoleScopeConfig> scopes) {
    Map<String, ClientRepresentation> managedByClientId = new LinkedHashMap<>();
    realmManager.getRealmResource().clients().findAll().stream()
        .filter(naming::isManaged)
        .forEach(client -> managedByClientId.put(client.getClientId(), client));
    RoleMappings roleMappings =
        new RoleMappings(realmManager, changes, Target.SCOPE_REALM_ROLE, Target.SCOPE_CLIENT_ROLE);
    Map<String, RoleScopeConfig> scopesByClientId = new LinkedHashMap<>();
    for (RoleScopeConfig scope : scopes) {
      assertRoleScopeIsProvisionable(scope, managedByClientId.get(scope.clientId()));
      Validate.isTrue(
          scopesByClientId.put(scope.clientId(), scope) == null,
          "The role scope of client '%s' is declared more than once",
          scope.clientId());
      roleMappings.resolve(
          "The role scope of client '" + scope.clientId() + "'",
          RoleRef.of(scope.realmRoles(), scope.clientRoles()));
    }

    managedByClientId.forEach(
        (clientId, client) -> {
          RoleScopeConfig scope =
              scopesByClientId.getOrDefault(clientId, RoleScopeConfig.builder(clientId).build());
          roleMappings.provision(
              realmManager.getRealmResource().clients().get(client.getId()).getScopeMappings(),
              false,
              RoleRef.of(scope.realmRoles(), scope.clientRoles()),
              clientId,
              role -> false);
        });
    return changes.result();
  }

  private void assertRoleScopeIsProvisionable(RoleScopeConfig scope, ClientRepresentation client) {
    if (client == null) {
      throw new KeycloakException(
          "The role scope of client '"
              + scope.clientId()
              + "' cannot be provisioned: no managed client with that id. Its id has to carry the"
              + " prefix '"
              + naming.prefix(ManagedNaming.ManagedEntity.CLIENT)
              + "', and the client has to be provisioned first.");
    }
    // Every role the user holds is in scope then, so a declared one would have no effect.
    if (scope.declaresAny() && Boolean.TRUE.equals(client.isFullScopeAllowed())) {
      throw new KeycloakException(
          "Client '"
              + scope.clientId()
              + "' allows the full scope, so declaring its role scope has no effect. Set"
              + " fullScopeAllowed to false, or declare no roles.");
    }
    Validate.isTrue(
        !scope.clientRoles().containsKey(scope.clientId()),
        "Client '%s' declares its own roles in its role scope, where they always are. Leave them"
            + " out.",
        scope.clientId());
  }
}
