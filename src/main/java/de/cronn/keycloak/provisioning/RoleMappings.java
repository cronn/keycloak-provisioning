package de.cronn.keycloak.provisioning;

import de.cronn.keycloak.provisioning.Change.Target;
import de.cronn.keycloak.provisioning.differ.AbstractDiffer;
import jakarta.ws.rs.NotFoundException;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.function.Predicate;
import org.keycloak.admin.client.resource.RoleMappingResource;
import org.keycloak.admin.client.resource.RoleScopeResource;
import org.keycloak.admin.client.resource.RolesResource;
import org.keycloak.representations.idm.ClientRepresentation;
import org.keycloak.representations.idm.MappingsRepresentation;
import org.keycloak.representations.idm.RoleRepresentation;

/**
 * Brings the direct role mappings of whatever Keycloak maps roles onto — a group, a user, a
 * client's scope — to a declared set of realm and client roles. The declared roles are resolved up
 * front, so an unknown one fails before the caller's first write, as does one a provisioned holder
 * may not be given (see {@link RolesKeptByProvisioning}).
 */
final class RoleMappings {

  private final RealmManager realmManager;
  private final Changes changes;
  private final Target realmTarget;
  private final Target clientTarget;

  /** {@code null} for holders created on demand, which may be given any role. */
  private final RolesKeptByProvisioning keptRoles;

  private final Map<RoleRef, RoleRepresentation> resolved = new LinkedHashMap<>();

  private final Map<String, ClientRepresentation> clientsByClientId = new LinkedHashMap<>();

  /**
   * @param provisioned whether the holders are provisioned, so that they may only be given roles
   *     provisioning keeps
   */
  RoleMappings(
      RealmManager realmManager,
      Changes changes,
      Target realmTarget,
      Target clientTarget,
      boolean provisioned) {
    this.realmManager = realmManager;
    this.changes = changes;
    this.realmTarget = realmTarget;
    this.clientTarget = clientTarget;
    this.keptRoles = provisioned ? new RolesKeptByProvisioning(realmManager) : null;
  }

  /**
   * @param owner the declaring object as error messages name it, e.g. {@code "Group '/Staff'"}
   */
  void resolve(String owner, Set<RoleRef> declared) {
    for (RoleRef ref : declared) {
      if (resolved.containsKey(ref)) {
        continue;
      }
      ClientRepresentation client = ref.isClientRole() ? client(owner, ref.clientId()) : null;
      RolesResource roles =
          client != null
              ? realmManager.getRealmResource().clients().get(client.getId()).roles()
              : realmManager.getRealmResource().roles();
      RoleRepresentation role =
          findRole(roles, ref.name())
              .orElseThrow(
                  () ->
                      new KeycloakException(
                          owner + " declares " + describe(ref) + ", which does not exist"));
      if (keptRoles != null) {
        keptRoles.assertKept(owner + " declares " + describe(ref), ref, client);
      }
      resolved.put(ref, role);
    }
  }

  /**
   * @param kept mapped roles that are never removed, whether declared or not
   */
  void provision(
      RoleMappingResource holder,
      Set<RoleRef> declared,
      String parent,
      Predicate<RoleRepresentation> kept) {
    Map<RoleRef, RoleRepresentation> mapped = mappedRoles(holder.getAll(), kept);
    AbstractDiffer<RoleRef> differ =
        new AbstractDiffer<>(
            List.copyOf(mapped.keySet()),
            List.copyOf(declared),
            (target, source) -> {},
            RoleRef::key);
    Map<Container, List<RoleRef>> toRemove = byContainer(differ.getElementsToDelete(), mapped);
    Map<Container, List<RoleRef>> toAdd = byContainer(differ.getElementsToAdd(), resolved);

    Set<Container> containers = new LinkedHashSet<>(toRemove.keySet());
    containers.addAll(toAdd.keySet());
    for (Container container : containers) {
      RoleScopeResource roleMapper = container.roleMapper(holder);
      List<RoleRef> removed = toRemove.getOrDefault(container, List.of());
      if (!removed.isEmpty()) {
        removed.forEach(ref -> changes.removed(target(ref), ref.toString(), parent));
        roleMapper.remove(removed.stream().map(mapped::get).toList());
      }
      List<RoleRef> added = toAdd.getOrDefault(container, List.of());
      if (!added.isEmpty()) {
        added.forEach(ref -> changes.added(target(ref), ref.toString(), parent));
        roleMapper.add(added.stream().map(resolved::get).toList());
      }
    }
  }

  private static Map<RoleRef, RoleRepresentation> mappedRoles(
      MappingsRepresentation mapped, Predicate<RoleRepresentation> kept) {
    Map<RoleRef, RoleRepresentation> roles = new LinkedHashMap<>();
    if (mapped.getRealmMappings() != null) {
      mapped.getRealmMappings().stream()
          .filter(kept.negate())
          .forEach(role -> roles.put(RoleRef.realm(role.getName()), role));
    }
    if (mapped.getClientMappings() != null) {
      mapped
          .getClientMappings()
          .forEach(
              (clientId, client) -> {
                if (client.getMappings() != null) {
                  client.getMappings().stream()
                      .filter(kept.negate())
                      .forEach(role -> roles.put(RoleRef.client(clientId, role.getName()), role));
                }
              });
    }
    return roles;
  }

  /** Keycloak writes the mappings of one container per request. */
  private static Map<Container, List<RoleRef>> byContainer(
      List<RoleRef> refs, Map<RoleRef, RoleRepresentation> roles) {
    Map<Container, List<RoleRef>> byContainer = new LinkedHashMap<>();
    refs.forEach(
        ref ->
            byContainer
                .computeIfAbsent(Container.of(roles.get(ref)), container -> new ArrayList<>())
                .add(ref));
    return byContainer;
  }

  private Target target(RoleRef ref) {
    return ref.isClientRole() ? clientTarget : realmTarget;
  }

  private static String describe(RoleRef ref) {
    return ref.isClientRole()
        ? "role '" + ref.name() + "' of client '" + ref.clientId() + "'"
        : "realm role '" + ref.name() + "'";
  }

  private ClientRepresentation client(String owner, String clientId) {
    return clientsByClientId.computeIfAbsent(
        clientId,
        id ->
            realmManager.getRealmResource().clients().findByClientId(id).stream()
                .findFirst()
                .orElseThrow(
                    () ->
                        new KeycloakException(
                            owner
                                + " declares roles of client '"
                                + id
                                + "', which does not exist")));
  }

  static Optional<RoleRepresentation> findRole(RolesResource roles, String name) {
    try {
      return Optional.of(roles.get(name).toRepresentation());
    } catch (NotFoundException e) {
      return Optional.empty();
    }
  }

  /** Where a role lives as Keycloak addresses its mappings: the realm, or a client by its id. */
  private record Container(boolean isClient, String id) {

    static Container of(RoleRepresentation role) {
      return new Container(Boolean.TRUE.equals(role.getClientRole()), role.getContainerId());
    }

    RoleScopeResource roleMapper(RoleMappingResource holder) {
      return isClient ? holder.clientLevel(id) : holder.realmLevel();
    }
  }
}
