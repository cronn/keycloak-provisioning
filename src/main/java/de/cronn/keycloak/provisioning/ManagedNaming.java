package de.cronn.keycloak.provisioning;

import java.util.Locale;
import java.util.Objects;
import org.apache.commons.lang3.Validate;
import org.keycloak.representations.idm.ClientRepresentation;
import org.keycloak.representations.idm.ClientScopeRepresentation;
import org.keycloak.representations.idm.GroupRepresentation;
import org.keycloak.representations.idm.RoleRepresentation;
import org.keycloak.representations.idm.UserRepresentation;

/**
 * How this library names the objects it manages. The prefix is a deletion fence: the provisioning
 * methods remove every object they recognize as managed that is no longer configured, so a realm
 * has to be provisioned with the same naming for its whole lifetime.
 *
 * <p>It means exactly that — "provisioned by this library" — and nothing else. It is not a tenant
 * or project marker: in a Keycloak that serves one application, every object belongs to that
 * application anyway, so {@link #standard()} is almost always the right choice.
 *
 * <p>Groups and roles get a different prefix than clients because their names are shown to people
 * in the admin console, where {@code system-} reads badly.
 */
public final class ManagedNaming {

  /** Prefix of managed clients in the {@link #standard()} naming. */
  public static final String STANDARD_CLIENT_PREFIX = "system-";

  /** Prefix of managed groups in the {@link #standard()} naming. */
  public static final String STANDARD_GROUP_PREFIX = "[System] ";

  /** Prefix of managed roles in the {@link #standard()} naming. */
  public static final String STANDARD_ROLE_PREFIX = "[System] ";

  /** Prefix of managed client scopes in the {@link #standard()} naming. */
  public static final String STANDARD_CLIENT_SCOPE_PREFIX = "system-";

  /** Prefix of managed users in the {@link #standard()} naming. */
  public static final String STANDARD_USER_PREFIX = "system-";

  private final String clientPrefix;
  private final String groupPrefix;
  private final String rolePrefix;
  private final String clientScopePrefix;
  private final String userPrefix;
  private final String provisioningClientId;

  private ManagedNaming(
      String clientPrefix,
      String groupPrefix,
      String rolePrefix,
      String clientScopePrefix,
      String userPrefix,
      String provisioningClientId) {
    this.clientPrefix = Validate.notBlank(clientPrefix, "client prefix must not be blank");
    this.groupPrefix = Validate.notBlank(groupPrefix, "group prefix must not be blank");
    this.rolePrefix = Validate.notBlank(rolePrefix, "role prefix must not be blank");
    this.clientScopePrefix =
        Validate.notBlank(clientScopePrefix, "client scope prefix must not be blank");
    Validate.notBlank(userPrefix, "user prefix must not be blank");
    // Keycloak stores usernames lower-cased, so an upper-case prefix would never match.
    Validate.isTrue(
        userPrefix.equals(userPrefix.toLowerCase(Locale.ROOT)),
        "user prefix must be lower-case, but was '%s'",
        userPrefix);
    this.userPrefix = userPrefix;
    this.provisioningClientId = provisioningClientId;
  }

  /**
   * Returns the naming with the standard prefixes.
   *
   * @return the standard naming
   */
  public static ManagedNaming standard() {
    return new ManagedNaming(
        STANDARD_CLIENT_PREFIX,
        STANDARD_GROUP_PREFIX,
        STANDARD_ROLE_PREFIX,
        STANDARD_CLIENT_SCOPE_PREFIX,
        STANDARD_USER_PREFIX,
        null);
  }

  /**
   * Every prefix has to be given: group and role names are shown to people in the admin console, so
   * reusing a technical client prefix there produces names nobody wants to read.
   *
   * @param clientPrefix the prefix of managed clients
   * @param groupPrefix the prefix of managed groups
   * @param rolePrefix the prefix of managed roles
   * @param clientScopePrefix the prefix of managed client scopes
   * @param userPrefix the prefix of managed users
   * @return the naming
   */
  public static ManagedNaming custom(
      String clientPrefix,
      String groupPrefix,
      String rolePrefix,
      String clientScopePrefix,
      String userPrefix) {
    return new ManagedNaming(
        clientPrefix, groupPrefix, rolePrefix, clientScopePrefix, userPrefix, null);
  }

  /**
   * The same naming, with the provisioning client held outside the fence. A consumer whose own
   * convention already puts that client inside the managed namespace would otherwise have the
   * library delete the identity it is connected as on the first run that does not redeclare it.
   *
   * @param provisioningClientId the {@code clientId} of the provisioning client
   * @return the naming excluding that client from the fence
   */
  public ManagedNaming withProvisioningClient(String provisioningClientId) {
    return new ManagedNaming(
        clientPrefix,
        groupPrefix,
        rolePrefix,
        clientScopePrefix,
        userPrefix,
        Validate.notBlank(provisioningClientId, "provisioning client id must not be blank"));
  }

  /**
   * Builds the managed name of a client.
   *
   * @param clientId the client id without the managed prefix
   * @return the unprefixed and prefixed name
   * @throws IllegalArgumentException if the id is blank or already carries the prefix
   */
  public ManagedName clientId(String clientId) {
    return name(ManagedEntity.CLIENT, clientId);
  }

  /**
   * Builds the managed name of a group.
   *
   * @param groupName the group name without the managed prefix
   * @return the unprefixed and prefixed name
   * @throws IllegalArgumentException if the name is blank or already carries the prefix
   */
  public ManagedName groupName(String groupName) {
    return name(ManagedEntity.GROUP, groupName);
  }

  /**
   * Builds the managed name of a role.
   *
   * @param roleName the role name without the managed prefix
   * @return the unprefixed and prefixed name
   * @throws IllegalArgumentException if the name is blank or already carries the prefix
   */
  public ManagedName roleName(String roleName) {
    return name(ManagedEntity.ROLE, roleName);
  }

  /**
   * Builds the managed name of a client scope.
   *
   * @param clientScopeName the scope name without the managed prefix
   * @return the unprefixed and prefixed name
   * @throws IllegalArgumentException if the name is blank or already carries the prefix
   */
  public ManagedName clientScopeName(String clientScopeName) {
    return name(ManagedEntity.CLIENT_SCOPE, clientScopeName);
  }

  /**
   * Builds the managed name of a user.
   *
   * @param username the username without the managed prefix
   * @return the unprefixed and prefixed name
   * @throws IllegalArgumentException if the name is blank or already carries the prefix
   */
  public ManagedName username(String username) {
    return name(ManagedEntity.USER, username);
  }

  /**
   * Whether the client is one this library provisions, i.e. whether the provisioning may delete it.
   * Takes the representation rather than a string because a client is fenced by its {@code
   * clientId}, while {@code getName()} is a display name that must not be used here.
   *
   * @param client the client, fenced by its {@code clientId}
   * @return {@code true} if the client is managed
   */
  public boolean isManaged(ClientRepresentation client) {
    return isManaged(ManagedEntity.CLIENT, client.getClientId());
  }

  /**
   * Whether the group is one this library provisions.
   *
   * @param group the group, fenced by its name
   * @return {@code true} if the group is managed
   */
  public boolean isManaged(GroupRepresentation group) {
    return isManaged(ManagedEntity.GROUP, group.getName());
  }

  /**
   * Whether the role is one this library provisions.
   *
   * @param role the role, fenced by its name
   * @return {@code true} if the role is managed
   */
  public boolean isManaged(RoleRepresentation role) {
    return isManaged(ManagedEntity.ROLE, role.getName());
  }

  /**
   * Whether the client scope is one this library provisions.
   *
   * @param clientScope the client scope, fenced by its name
   * @return {@code true} if the client scope is managed
   */
  public boolean isManaged(ClientScopeRepresentation clientScope) {
    return isManaged(ManagedEntity.CLIENT_SCOPE, clientScope.getName());
  }

  /**
   * Whether the user is one this library provisions.
   *
   * @param user the user, fenced by its username
   * @return {@code true} if the user is managed
   */
  public boolean isManaged(UserRepresentation user) {
    return isManaged(ManagedEntity.USER, user.getUsername());
  }

  /**
   * For the cases where only the name is at hand; prefer the representation overloads.
   *
   * @param entity the kind of object
   * @param name the name of the object
   * @return {@code true} if the object is managed
   */
  public boolean isManaged(ManagedEntity entity, String name) {
    Objects.requireNonNull(name);
    if (entity == ManagedEntity.CLIENT && name.equals(provisioningClientId)) {
      return false;
    }
    return name.startsWith(prefix(entity));
  }

  boolean isProvisioningClient(String clientId) {
    return clientId.equals(provisioningClientId);
  }

  /**
   * Returns the prefix of managed objects of a kind.
   *
   * @param entity the kind of object
   * @return the prefix
   */
  public String prefix(ManagedEntity entity) {
    return switch (entity) {
      case CLIENT -> clientPrefix;
      case GROUP -> groupPrefix;
      case ROLE -> rolePrefix;
      case CLIENT_SCOPE -> clientScopePrefix;
      case USER -> userPrefix;
    };
  }

  private ManagedName name(ManagedEntity entity, String unprefixedName) {
    Validate.notBlank(unprefixedName, "name must not be blank");
    String prefix = prefix(entity);
    Validate.isTrue(
        !unprefixedName.startsWith(prefix),
        "name must be given without the '%s' prefix, but was '%s'",
        prefix,
        unprefixedName);
    return new ManagedName(unprefixedName, prefix + unprefixedName);
  }

  /** The kinds of object this library fences by name. */
  public enum ManagedEntity {
    /** A client, fenced by its client id. */
    CLIENT,
    /** A group, fenced by its name. */
    GROUP,
    /** A role, fenced by its name. */
    ROLE,
    /** A client scope, fenced by its name. */
    CLIENT_SCOPE,
    /** A user, fenced by its username. */
    USER
  }
}
