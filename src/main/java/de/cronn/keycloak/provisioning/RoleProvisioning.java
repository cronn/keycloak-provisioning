package de.cronn.keycloak.provisioning;

import de.cronn.keycloak.provisioning.ManagedNaming.ManagedEntity;
import de.cronn.keycloak.provisioning.differ.RoleRepresentationDiffer;
import de.cronn.keycloak.provisioning.differ.ToUpdate;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.stream.Collectors;
import org.apache.commons.lang3.Validate;
import org.keycloak.representations.idm.ClientRepresentation;
import org.keycloak.representations.idm.RoleRepresentation;

/**
 * Provisions the managed realm roles and the managed roles of managed clients. Every role is
 * written before any composite, so a composite may name a role declared further down or in another
 * container.
 */
final class RoleProvisioning {

  private final ManagedNaming naming;
  private final RoleWrites writes;
  private final KeycloakProvidedRoles keycloakProvidedRoles;

  RoleProvisioning(RealmManager realmManager, Changes changes) {
    this.naming = realmManager.naming();
    this.writes = new RoleWrites(realmManager, true, changes);
    this.keycloakProvidedRoles = new KeycloakProvidedRoles(realmManager);
  }

  ProvisioningResult provision(
      List<RoleConfig> realmRoles, Map<String, List<RoleConfig>> clientRoles) {
    Map<RoleRef, RoleConfig> declared = declaredByRef(realmRoles, clientRoles);
    List<String> containers = new ArrayList<>();
    containers.add(null);
    writes.clients().stream()
        .filter(naming::isManaged)
        .map(ClientRepresentation::getClientId)
        .forEach(containers::add);
    declared.forEach((ref, role) -> assertCompositesResolve(ref, role, declared.keySet()));
    assertNoCycles(declared);

    Map<String, RoleRepresentationDiffer> differs = new LinkedHashMap<>();
    for (String clientId : containers) {
      List<RoleConfig> roles =
          clientId == null ? realmRoles : clientRoles.getOrDefault(clientId, List.of());
      differs.put(clientId, differ(clientId, roles));
    }

    differs.forEach(
        (clientId, differ) ->
            differ
                .getElementsToAdd()
                .forEach(
                    role -> {
                      RoleRef ref = new RoleRef(clientId, role.getName());
                      writes.create(ref, declared.get(ref));
                    }));
    differs.forEach((clientId, differ) -> differ.getElementsToDelete().forEach(writes::delete));
    differs.forEach(
        (clientId, differ) -> {
          for (ToUpdate<RoleRepresentation> update : differ.getElementsToUpdate()) {
            writes.update(new RoleRef(clientId, update.newState().getName()), update);
          }
        });

    declared.forEach(
        (ref, role) ->
            writes.provisionComposites(ref, writes.lookup(ref), RoleWrites.composites(role)));
    return writes.changes().result();
  }

  private Map<RoleRef, RoleConfig> declaredByRef(
      List<RoleConfig> realmRoles, Map<String, List<RoleConfig>> clientRoles) {
    Map<RoleRef, RoleConfig> declared = new LinkedHashMap<>();
    realmRoles.forEach(role -> declare(declared, RoleRef.realm(role.name()), role));
    clientRoles.forEach(
        (clientId, roles) -> {
          assertClientIsManaged(clientId);
          roles.forEach(role -> declare(declared, RoleRef.client(clientId, role.name()), role));
        });
    return declared;
  }

  private void declare(Map<RoleRef, RoleConfig> declared, RoleRef ref, RoleConfig role) {
    writes.assertOnThisSide(ref);
    Validate.isTrue(declared.put(ref, role) == null, "Role '%s' is declared more than once", ref);
  }

  private void assertClientIsManaged(String clientId) {
    ClientRepresentation client = writes.client(clientId);
    if (client == null) {
      throw new KeycloakException(
          "Roles of client '" + clientId + "' cannot be provisioned: no such client in the realm");
    }
    if (!naming.isManaged(client)) {
      throw new KeycloakException(
          "Roles of client '"
              + clientId
              + "' cannot be provisioned: only managed clients, whose id carries the prefix '"
              + naming.prefix(ManagedEntity.CLIENT)
              + "', get their roles provisioned");
    }
  }

  /**
   * A managed role that is not declared would be deleted by this very run, so it cannot be a
   * composite of one that is. Nor can an unmanaged role other than Keycloak's own: on-demand
   * administration could delete or rename it, and the next run would fail on it. The same goes for
   * {@code uma_protection} of an unmanaged client, which goes with its client.
   */
  private void assertCompositesResolve(RoleRef ref, RoleConfig role, Set<RoleRef> declared) {
    for (RoleRef composite : RoleWrites.composites(role)) {
      if (declared.contains(composite)) {
        continue;
      }
      RoleRepresentation existing = writes.resolveComposite(ref, composite);
      ClientRepresentation client =
          composite.isClientRole() ? writes.client(composite.clientId()) : null;
      if (keycloakProvidedRoles.isKeycloakProvided(composite, client)) {
        if (isManagedContainer(composite.clientId())
            || KeycloakProvidedRoles.isKeycloakProvided(client)) {
          continue;
        }
        throw new KeycloakException(
            "Role '"
                + ref
                + "' declares composite '"
                + composite
                + "' of unmanaged client '"
                + composite.clientId()
                + "', which could be deleted on demand and take the role with it");
      }
      if (isManagedContainer(composite.clientId()) && naming.isManaged(existing)) {
        throw new KeycloakException(
            "Role '"
                + ref
                + "' declares composite '"
                + composite
                + "', which carries the managed prefix but is not declared, so this run would"
                + " delete it");
      }
      throw new KeycloakException(
          "Role '"
              + ref
              + "' declares composite '"
              + composite
              + "', which is neither managed nor one of Keycloak's own: a managed role can only"
              + " include roles that are");
    }
  }

  /**
   * Keycloak accepts a cycle, even a role including itself, so nothing else would stop one. Only
   * the declared composites are followed: a cycle through one of Keycloak's own roles whose
   * composites were changed, such as the default role, goes undetected. Following those would take
   * a read per role and race with concurrent writes, and a cycle breaks nothing.
   */
  private void assertNoCycles(Map<RoleRef, RoleConfig> declared) {
    Set<RoleRef> done = new HashSet<>();
    for (RoleRef ref : declared.keySet()) {
      assertNoCycle(ref, declared, new ArrayList<>(), done);
    }
  }

  private void assertNoCycle(
      RoleRef ref, Map<RoleRef, RoleConfig> declared, List<RoleRef> path, Set<RoleRef> done) {
    if (done.contains(ref) || !declared.containsKey(ref)) {
      return;
    }
    int start = path.indexOf(ref);
    if (start >= 0) {
      List<RoleRef> cycle = new ArrayList<>(path.subList(start, path.size()));
      cycle.add(ref);
      throw new KeycloakException(
          "Role '"
              + ref
              + "' includes itself through its composites: "
              + cycle.stream().map(RoleRef::toString).collect(Collectors.joining(" -> ")));
    }
    path.add(ref);
    for (RoleRef composite : RoleWrites.composites(declared.get(ref))) {
      assertNoCycle(composite, declared, path, done);
    }
    path.removeLast();
    done.add(ref);
  }

  /** {@code clientId} {@code null} stands for the realm. */
  private RoleRepresentationDiffer differ(String clientId, List<RoleConfig> roles) {
    List<RoleRepresentation> existing =
        writes.existing(clientId).stream().filter(naming::isManaged).toList();
    List<RoleRepresentation> desired = roles.stream().map(RoleWrites::toRepresentation).toList();
    return new RoleRepresentationDiffer(existing, desired);
  }

  private boolean isManagedContainer(String clientId) {
    return clientId == null || naming.isManaged(writes.client(clientId));
  }
}
