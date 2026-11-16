package de.cronn.keycloak.provisioning;

import de.cronn.keycloak.provisioning.Change.Target;
import de.cronn.keycloak.provisioning.differ.AbstractDiffer;
import de.cronn.keycloak.provisioning.differ.RoleRepresentationDiffer;
import jakarta.ws.rs.NotFoundException;
import java.util.Arrays;
import java.util.List;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;
import org.apache.commons.lang3.Validate;
import org.keycloak.admin.client.resource.RoleScopeResource;
import org.keycloak.representations.idm.ClientRepresentation;
import org.keycloak.representations.idm.RoleRepresentation;
import org.keycloak.representations.idm.UserRepresentation;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

/**
 * Creates, changes and deletes roles on demand, and grants them to users, as opposed to {@link
 * RealmManager#provisionManagedRoles(List, java.util.Map)}.
 *
 * <p>Only unprefixed roles can be written, also on a managed client, but none of Keycloak's own and
 * none of its clients or of the provisioning client. Composites and grants may name managed roles.
 *
 * <p>Every write is strict: creating something that exists, or changing something that does not,
 * fails rather than falling back to the other.
 */
public final class RoleAdministration {

  private static final Logger log = LoggerFactory.getLogger(RoleAdministration.class);

  /** Keycloak creates it in every client with authorization services enabled. */
  private static final String UMA_PROTECTION = "uma_protection";

  private static final Set<String> KEYCLOAK_REALM_ROLES =
      Set.of("offline_access", "uma_authorization");

  private static final Set<String> KEYCLOAK_MASTER_REALM_ROLES = Set.of("admin", "create-realm");

  /** Keycloak marks its per-realm admin clients, e.g. {@code <realm>-realm} in master. */
  private static final String REALM_CLIENT_ATTRIBUTE = "realm_client";

  private final RealmManager realmManager;

  /** Fixed for a realm's lifetime, so read once. */
  private volatile String defaultRoleName;

  public RoleAdministration(RealmManager realmManager) {
    this.realmManager = Objects.requireNonNull(realmManager);
  }

  /** Creates a realm role with its composites, and returns its id. */
  public String createRealmRole(RoleConfig role) {
    return create(writes(), null, role);
  }

  /** Creates a client role with its composites, and returns its id. */
  public String createClientRole(String clientId, RoleConfig role) {
    RoleWrites writes = writes();
    requireWritableClient(writes, clientId);
    return create(writes, clientId, role);
  }

  private String create(RoleWrites writes, String clientId, RoleConfig role) {
    RoleRef ref = new RoleRef(clientId, role.name());
    requireWritableName(writes, ref);
    if (writes.lookup(ref) != null) {
      throw new KeycloakException("Role '" + ref + "' already exists");
    }
    Set<RoleRef> composites = RoleWrites.composites(role);
    composites.forEach(composite -> writes.resolveComposite(ref, composite));

    RoleRepresentation created = writes.create(ref, role);
    writes.provisionComposites(ref, created, true, composites);
    return created.getId();
  }

  /**
   * Brings the role's name, description, attributes and composites to {@code role}. Matched by id,
   * so a new name renames the role and keeps its grants.
   */
  public void updateRole(String roleId, RoleConfig role) {
    RoleWrites writes = writes();
    RoleRepresentation current = getWritableRole(writes, roleId);
    RoleRef ref = new RoleRef(writes.refOf(current).clientId(), role.name());
    requireWritableName(writes, ref);
    Set<RoleRef> composites = RoleWrites.composites(role);
    composites.forEach(composite -> writes.resolveComposite(ref, composite));

    AbstractDiffer.compare(
            current, RoleWrites.toRepresentation(role), RoleRepresentationDiffer.updater())
        .ifPresent(update -> writes.update(ref, update));
    writes.provisionComposites(ref, current, false, composites);
  }

  /** Keycloak also removes the role from every composite, user, group and client scope. */
  public void deleteRole(String roleId) {
    RoleWrites writes = writes();
    writes.delete(getWritableRole(writes, roleId));
  }

  /** Any realm role, managed or not. */
  public Optional<RoleRepresentation> findRealmRole(String name) {
    Validate.notBlank(name, "role name must not be blank");
    return RoleMappings.findRole(realmManager.getRealmResource().roles(), name);
  }

  /** Any role of any client, managed or not, Keycloak's own included. */
  public Optional<RoleRepresentation> findClientRole(String clientId, String name) {
    Validate.notBlank(clientId, "clientId must not be blank");
    Validate.notBlank(name, "role name must not be blank");
    return realmManager.getRealmResource().clients().findByClientId(clientId).stream()
        .findFirst()
        .flatMap(
            client ->
                RoleMappings.findRole(
                    realmManager.getRealmResource().clients().get(client.getId()).roles(), name));
  }

  /** Any role, managed or not. */
  public Optional<RoleRepresentation> findRoleById(String roleId) {
    Validate.notBlank(roleId, "role id must not be blank");
    try {
      return Optional.of(realmManager.getRealmResource().rolesById().getRole(roleId));
    } catch (NotFoundException e) {
      return Optional.empty();
    }
  }

  /**
   * Grants any role, managed or not, directly to a user that is neither managed nor a client's
   * service account.
   */
  public void grantRole(String roleId, String userId) {
    RoleWrites writes = writes();
    RoleRepresentation role = getRole(writes, roleId);
    UserRepresentation user = new UserAdministration(realmManager).getChangeableUser(userId);
    RoleRef ref = writes.refOf(role);
    RoleScopeResource scope = userScope(userId, role);
    if (isGranted(scope, roleId)) {
      throw new KeycloakException(
          "User '" + user.getUsername() + "' already has role '" + ref + "'");
    }
    writes.changes().added(userTarget(ref), ref.toString(), user.getUsername());
    scope.add(List.of(role));
  }

  /**
   * Revokes a role granted directly. One the user holds through a group or a composite stays in
   * effect.
   */
  public void revokeRole(String roleId, String userId) {
    RoleWrites writes = writes();
    RoleRepresentation role = getRole(writes, roleId);
    UserRepresentation user = new UserAdministration(realmManager).getChangeableUser(userId);
    RoleRef ref = writes.refOf(role);
    RoleScopeResource scope = userScope(userId, role);
    if (!isGranted(scope, roleId)) {
      throw new KeycloakException(
          "User '" + user.getUsername() + "' has not been granted role '" + ref + "' directly");
    }
    writes.changes().removed(userTarget(ref), ref.toString(), user.getUsername());
    scope.remove(List.of(role));
  }

  private RoleScopeResource userScope(String userId, RoleRepresentation role) {
    return Boolean.TRUE.equals(role.getClientRole())
        ? realmManager.getUserResource(userId).roles().clientLevel(role.getContainerId())
        : realmManager.getUserResource(userId).roles().realmLevel();
  }

  private static boolean isGranted(RoleScopeResource scope, String roleId) {
    return scope.listAll().stream().anyMatch(role -> roleId.equals(role.getId()));
  }

  private static Target userTarget(RoleRef ref) {
    return ref.clientId() == null ? Target.USER_REALM_ROLE : Target.USER_CLIENT_ROLE;
  }

  private RoleRepresentation getWritableRole(RoleWrites writes, String roleId) {
    RoleRepresentation role = getRole(writes, roleId);
    RoleRef ref = writes.refOf(role);
    if (ref.clientId() != null) {
      requireWritableClient(writes, ref.clientId());
    }
    requireWritableName(writes, ref);
    return role;
  }

  private static RoleRepresentation getRole(RoleWrites writes, String roleId) {
    Validate.notBlank(roleId, "role id must not be blank");
    try {
      return writes.rolesById().getRole(roleId);
    } catch (NotFoundException e) {
      throw new KeycloakException("No role with id '" + roleId + "'", e);
    }
  }

  private void requireWritableName(RoleWrites writes, RoleRef ref) {
    Validate.notBlank(ref.name(), "role name must not be blank");
    writes.assertOnThisSide(ref);
    if (isKeycloakProvided(ref)) {
      throw new KeycloakException(
          "Role '" + ref + "' is one of Keycloak's own and cannot be changed on demand");
    }
  }

  private boolean isKeycloakProvided(RoleRef ref) {
    if (ref.clientId() != null) {
      return UMA_PROTECTION.equals(ref.name());
    }
    if (KEYCLOAK_REALM_ROLES.contains(ref.name())) {
      return true;
    }
    if ("master".equals(realmManager.getRealmName())
        && KEYCLOAK_MASTER_REALM_ROLES.contains(ref.name())) {
      return true;
    }
    return ref.name().equals(defaultRoleName());
  }

  private String defaultRoleName() {
    if (defaultRoleName == null) {
      defaultRoleName =
          realmManager.getRealmResource().toRepresentation().getDefaultRole().getName();
    }
    return defaultRoleName;
  }

  private void requireWritableClient(RoleWrites writes, String clientId) {
    Validate.notBlank(clientId, "clientId must not be blank");
    ClientRepresentation client = writes.client(clientId);
    if (client == null) {
      throw new KeycloakException("No client '" + clientId + "'");
    }
    if (realmManager.naming().isProvisioningClient(clientId)) {
      throw new KeycloakException(
          "Roles of client '"
              + clientId
              + "' cannot be changed on demand: it is the provisioning client");
    }
    boolean isRealmClient =
        client.getAttributes() != null
            && "true".equals(client.getAttributes().get(REALM_CLIENT_ATTRIBUTE));
    if (isRealmClient
        || Arrays.stream(KeycloakProvidedClient.values())
            .anyMatch(builtIn -> builtIn.getClientId().equals(clientId))) {
      throw new KeycloakException(
          "Roles of client '"
              + clientId
              + "' cannot be changed on demand: it is one of Keycloak's own");
    }
  }

  private RoleWrites writes() {
    return new RoleWrites(realmManager, false, new Changes(log, realmManager.getRealmName()));
  }
}
