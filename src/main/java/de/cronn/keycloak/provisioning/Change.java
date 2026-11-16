package de.cronn.keycloak.provisioning;

/**
 * One write a provisioning run sent to Keycloak.
 *
 * @param target the kind of object that changed
 * @param name the changed object's identifier: client id, scope or flow alias, username, ...
 * @param parent what the object belongs to, {@code null} at the top level. Client roles appear as
 *     {@code <clientId>:<role>}.
 * @param type whether the object was added, updated or removed
 * @param diff the masked JSON diff of an {@link Type#UPDATED} object, otherwise {@code null}
 */
public record Change(Target target, String name, String parent, Type type, String diff) {

  /** The kind of write a {@link Change} describes. */
  public enum Type {
    /** The object was created. */
    ADDED,
    /** The object was modified. */
    UPDATED,
    /** The object was deleted. */
    REMOVED
  }

  /** The kind of Keycloak object a {@link Change} applies to. */
  public enum Target {
    /** The realm itself. */
    REALM("realm"),
    /** A client. */
    CLIENT("client"),
    /** A client Keycloak provides in every realm. */
    BUILT_IN_CLIENT("built-in client"),
    /** A client scope. */
    CLIENT_SCOPE("client scope"),
    /** A realm default client scope assignment. */
    DEFAULT_CLIENT_SCOPE("default client scope"),
    /** A realm optional client scope assignment. */
    OPTIONAL_CLIENT_SCOPE("optional client scope"),
    /** A protocol mapper of a client or client scope. */
    PROTOCOL_MAPPER("protocol mapper"),
    /** An authentication flow. */
    FLOW("authentication flow"),
    /** An execution or sub-flow inside an authentication flow. */
    EXECUTION("authentication execution"),
    /** A required action. */
    REQUIRED_ACTION("required action"),
    /** The realm's user profile configuration. */
    USER_PROFILE("user profile"),
    /** A composite role of the realm's default role. */
    DEFAULT_ROLE_COMPOSITE("default role composite"),
    /** A group. */
    GROUP("group"),
    /** A realm role mapped to a group. */
    GROUP_REALM_ROLE("group realm role mapping"),
    /** A client role mapped to a group. */
    GROUP_CLIENT_ROLE("group client role mapping"),
    /** A user's membership in a group. */
    GROUP_MEMBER("group member"),
    /** A realm role, or a client role with the client id as parent. */
    ROLE("role"),
    /** A realm role that is a composite of a role. */
    ROLE_REALM_COMPOSITE("role realm composite"),
    /** A client role that is a composite of a role. */
    ROLE_CLIENT_COMPOSITE("role client composite"),
    /** A user. */
    USER("user"),
    /** A realm role mapped to a user. */
    USER_REALM_ROLE("user realm role mapping"),
    /** A client role mapped to a user. */
    USER_CLIENT_ROLE("user client role mapping"),
    /** A realm role in a client's scope. */
    SCOPE_REALM_ROLE("realm role scope mapping"),
    /** A client role in a client's scope. */
    SCOPE_CLIENT_ROLE("client role scope mapping"),
    /** A user's password. */
    PASSWORD("password"),
    /** A permanent administrator user. */
    PERMANENT_ADMIN("permanent admin");

    private final String label;

    /**
     * Creates a target.
     *
     * @param label the human-readable name used in log messages
     */
    Target(String label) {
      this.label = label;
    }

    /**
     * Returns the human-readable name used in log messages.
     *
     * @return the label
     */
    public String label() {
      return label;
    }
  }
}
