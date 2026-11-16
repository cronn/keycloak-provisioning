package de.cronn.keycloak.provisioning;

import java.util.Locale;
import org.apache.commons.lang3.Validate;
import org.keycloak.representations.idm.CredentialRepresentation;
import org.keycloak.representations.idm.UserRepresentation;

/** Validation shared by everything that creates users from configuration. */
public final class UserFields {

  private static final String GROUPS = "Grant memberships through GroupAdministration instead.";
  private static final String ROLES = "Grant roles through RoleAdministration instead.";

  private UserFields() {}

  /**
   * Keycloak stores usernames lower-cased, so a mixed-case one is never the name the realm actually
   * holds. Provisioning then compares the configured spelling against the stored one and takes the
   * user for unmanaged, deleting the account it just created. Rejected rather than lower-cased
   * silently, so the configuration says what the realm will contain.
   *
   * @param username the configured username
   * @return the username, unchanged
   */
  public static String requireLowerCaseUsername(String username) {
    Validate.notBlank(username, "username must not be blank");
    return requireLowerCase("username", username);
  }

  /**
   * Undeclared is fine: an email is optional, unlike a username.
   *
   * @param email the configured email, may be {@code null}
   * @return the email, unchanged
   */
  public static String requireLowerCaseEmail(String email) {
    return email == null ? null : requireLowerCase("email", email);
  }

  /** Keycloak ignores the roles on creation and the groups on an update. */
  static void requireNoMembershipsDeclared(UserRepresentation user) {
    requireNotDeclared(user.getUsername(), "realmRoles", user.getRealmRoles(), ROLES);
    requireNotDeclared(user.getUsername(), "clientRoles", user.getClientRoles(), ROLES);
    requireNotDeclared(user.getUsername(), "groups", user.getGroups(), GROUPS);
  }

  private static void requireNotDeclared(
      String username, String what, Object value, String instead) {
    if (value != null) {
      throw new KeycloakException(
          "User '"
              + username
              + "' declares "
              + what
              + ", which are not applied from a user. "
              + instead);
    }
  }

  /** Keycloak's reset-password endpoint ignores the type and stores any value as the password. */
  static void requireOnlyPasswordsDeclared(UserRepresentation user) {
    if (user.getCredentials() == null) {
      return;
    }
    for (CredentialRepresentation credential : user.getCredentials()) {
      if (!CredentialRepresentation.PASSWORD.equals(credential.getType())) {
        throw new KeycloakException(
            "User '"
                + user.getUsername()
                + "' declares a credential of type '"
                + credential.getType()
                + "'. Only passwords can be provisioned.");
      }
    }
  }

  private static String requireLowerCase(String field, String value) {
    Validate.isTrue(
        value.equals(value.toLowerCase(Locale.ROOT)),
        "%s must be lower-case, since Keycloak stores it that way, but was '%s'",
        field,
        value);
    return value;
  }
}
