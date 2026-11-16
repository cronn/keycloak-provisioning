package de.cronn.keycloak.provisioning;

import de.cronn.keycloak.provisioning.Change.Target;
import de.cronn.keycloak.provisioning.ManagedNaming.ManagedEntity;
import de.cronn.keycloak.provisioning.differ.AbstractDiffer;
import de.cronn.keycloak.provisioning.differ.ToUpdate;
import jakarta.ws.rs.ClientErrorException;
import jakarta.ws.rs.core.Response;
import java.util.Collection;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import org.keycloak.admin.client.resource.ClientsResource;
import org.keycloak.admin.client.resource.RoleByIdResource;
import org.keycloak.admin.client.resource.RolesResource;
import org.keycloak.representations.idm.ClientRepresentation;
import org.keycloak.representations.idm.RoleRepresentation;

/**
 * Writes roles and their composites. Shared by the provisioning of managed roles and the on-demand
 * administration of unmanaged ones, which differ in which side of the fence a name has to be on and
 * in what they validate around these writes.
 *
 * <p>What it reads is kept for its lifetime.
 */
final class RoleWrites {

  private final RealmManager realmManager;
  private final ManagedNaming naming;
  private final boolean managed;
  private final Changes changes;
  private final Map<String, ClientRepresentation> clientsByClientId = new LinkedHashMap<>();
  private final Map<String, String> clientIdsByUuid = new LinkedHashMap<>();
  private boolean allClientsRead;
  private final Set<String> containersRead = new HashSet<>();
  private final Map<RoleRef, RoleRepresentation> rolesByRef = new LinkedHashMap<>();

  RoleWrites(RealmManager realmManager, boolean managed, Changes changes) {
    this.realmManager = realmManager;
    this.naming = realmManager.naming();
    this.managed = managed;
    this.changes = changes;
  }

  Changes changes() {
    return changes;
  }

  /** All clients of the realm, read in one request on first use. */
  Collection<ClientRepresentation> clients() {
    if (!allClientsRead) {
      clientsResource().findAll().forEach(this::remember);
      allClientsRead = true;
    }
    return clientsByClientId.values();
  }

  /** {@code null} if the realm has no such client. */
  ClientRepresentation client(String clientId) {
    ClientRepresentation known = clientsByClientId.get(clientId);
    if (known != null || allClientsRead) {
      return known;
    }
    return clientsResource().findByClientId(clientId).stream()
        .findFirst()
        .map(this::remember)
        .orElse(null);
  }

  private ClientRepresentation remember(ClientRepresentation client) {
    clientsByClientId.put(client.getClientId(), client);
    clientIdsByUuid.put(client.getId(), client.getClientId());
    return client;
  }

  /**
   * A managed role without the prefix would be created but never recognized as existing again; an
   * unmanaged one with it would be deleted by the next provisioning run.
   */
  void assertOnThisSide(RoleRef ref) {
    boolean isManaged = naming.isManaged(ManagedEntity.ROLE, ref.name());
    if (isManaged == managed) {
      return;
    }
    if (managed) {
      throw new KeycloakException(
          "Role '"
              + ref
              + "' cannot be provisioned: its name must carry the configured prefix '"
              + naming.prefix(ManagedEntity.ROLE)
              + "'. Use ManagedNaming.roleName(...) to build it.");
    }
    throw new KeycloakException(
        "Role '"
            + ref
            + "' carries the managed prefix '"
            + naming.prefix(ManagedEntity.ROLE)
            + "' and is written by provisioning only");
  }

  /** The roles of a container as Keycloak holds them, managed or not. */
  List<RoleRepresentation> existing(String clientId) {
    readRoles(clientId);
    return rolesByRef.entrySet().stream()
        .filter(entry -> Objects.equals(entry.getKey().clientId(), clientId))
        .map(Map.Entry::getValue)
        .toList();
  }

  /**
   * {@code null} if there is no such role. Its client has to exist. Read by name unless its
   * container has been listed already.
   */
  RoleRepresentation lookup(RoleRef ref) {
    RoleRepresentation known = rolesByRef.get(ref);
    if (known != null || containersRead.contains(containerKey(ref.clientId()))) {
      return known;
    }
    return RoleMappings.findRole(rolesResource(ref.clientId()), ref.name())
        .map(
            role -> {
              rolesByRef.put(ref, role);
              return role;
            })
        .orElse(null);
  }

  RoleRepresentation resolveComposite(RoleRef owner, RoleRef composite) {
    if (composite.clientId() != null && client(composite.clientId()) == null) {
      throw new KeycloakException(
          "Role '"
              + owner
              + "' declares composites of client '"
              + composite.clientId()
              + "', which does not exist");
    }
    RoleRepresentation existing = lookup(composite);
    if (existing == null) {
      throw new KeycloakException(
          "Role '" + owner + "' declares composite '" + composite + "', which does not exist");
    }
    return existing;
  }

  /**
   * Keycloak's create answers with the role's name rather than its id, so the new role is read
   * back.
   */
  RoleRepresentation create(RoleRef ref, RoleConfig role) {
    changes.added(Target.ROLE, ref.name(), ref.clientId());
    RolesResource roles = rolesResource(ref.clientId());
    roles.create(toRepresentation(role));
    RoleRepresentation created = roles.get(ref.name()).toRepresentation();
    rolesByRef.put(ref, created);
    return created;
  }

  void update(RoleRef ref, ToUpdate<RoleRepresentation> update) {
    changes.updated(Target.ROLE, ref.name(), ref.clientId(), update.multiLineDiff());
    try {
      rolesById().updateRole(update.newState().getId(), update.newState());
    } catch (ClientErrorException e) {
      if (e.getResponse().getStatus() == Response.Status.CONFLICT.getStatusCode()) {
        throw new KeycloakException("Role '" + ref + "' already exists", e);
      }
      throw e;
    }
  }

  void delete(RoleRepresentation role) {
    RoleRef ref = refOf(role);
    changes.removed(Target.ROLE, ref.name(), ref.clientId());
    rolesById().deleteRole(role.getId());
    rolesByRef.remove(ref);
  }

  /** The declared composites are the role's full set: any other is removed. */
  void provisionComposites(
      RoleRef ref, RoleRepresentation role, boolean isNew, Set<RoleRef> declared) {
    List<RoleRepresentation> current =
        isNew || !Boolean.TRUE.equals(role.isComposite())
            ? List.of()
            : List.copyOf(rolesById().getRoleComposites(role.getId()));
    Map<RoleRef, RoleRepresentation> currentByRef = new LinkedHashMap<>();
    current.forEach(composite -> currentByRef.put(refOf(composite), composite));

    AbstractDiffer<RoleRef> differ =
        new AbstractDiffer<>(
            List.copyOf(currentByRef.keySet()),
            List.copyOf(declared),
            (target, source) -> {},
            RoleRef::key);
    List<RoleRepresentation> toRemove =
        differ.getElementsToDelete().stream().map(currentByRef::get).toList();
    if (!toRemove.isEmpty()) {
      differ
          .getElementsToDelete()
          .forEach(
              composite ->
                  changes.removed(
                      compositeTarget(composite), composite.toString(), ref.toString()));
      rolesById().deleteComposites(role.getId(), toRemove);
    }
    List<RoleRepresentation> toAdd = differ.getElementsToAdd().stream().map(this::lookup).toList();
    if (!toAdd.isEmpty()) {
      differ
          .getElementsToAdd()
          .forEach(
              composite ->
                  changes.added(compositeTarget(composite), composite.toString(), ref.toString()));
      rolesById().addComposites(role.getId(), toAdd);
    }
  }

  private static Target compositeTarget(RoleRef composite) {
    return composite.clientId() == null
        ? Target.ROLE_REALM_COMPOSITE
        : Target.ROLE_CLIENT_COMPOSITE;
  }

  /** A client role's container is its client's internal id. */
  RoleRef refOf(RoleRepresentation role) {
    return new RoleRef(
        Boolean.TRUE.equals(role.getClientRole()) ? clientIdOf(role.getContainerId()) : null,
        role.getName());
  }

  private String clientIdOf(String uuid) {
    String known = clientIdsByUuid.get(uuid);
    if (known != null) {
      return known;
    }
    return remember(clientsResource().get(uuid).toRepresentation()).getClientId();
  }

  static Set<RoleRef> composites(RoleConfig role) {
    return RoleRef.of(role.realmComposites(), role.clientComposites());
  }

  static RoleRepresentation toRepresentation(RoleConfig config) {
    RoleRepresentation role = new RoleRepresentation();
    role.setName(config.name());
    role.setDescription(config.description());
    role.setAttributes(config.attributes());
    return role;
  }

  /** In full: the brief listing leaves out the attributes, so drift in them would go unseen. */
  private void readRoles(String clientId) {
    if (!containersRead.add(containerKey(clientId))) {
      return;
    }
    rolesResource(clientId)
        .list(false)
        .forEach(role -> rolesByRef.putIfAbsent(new RoleRef(clientId, role.getName()), role));
  }

  private static String containerKey(String clientId) {
    return clientId == null ? "" : clientId;
  }

  RolesResource rolesResource(String clientId) {
    return clientId == null
        ? realmManager.getRealmResource().roles()
        : clientsResource().get(client(clientId).getId()).roles();
  }

  private ClientsResource clientsResource() {
    return realmManager.getRealmResource().clients();
  }

  RoleByIdResource rolesById() {
    return realmManager.getRealmResource().rolesById();
  }
}
