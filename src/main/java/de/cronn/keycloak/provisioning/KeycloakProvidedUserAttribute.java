package de.cronn.keycloak.provisioning;

/** User-profile attributes Keycloak declares in every realm itself. */
public enum KeycloakProvidedUserAttribute {
  /** The {@code username} attribute. */
  USERNAME("username", false),
  /** The {@code email} attribute. */
  EMAIL("email", false),
  /** The {@code firstName} attribute. */
  FIRST_NAME("firstName", true),
  /** The {@code lastName} attribute. */
  LAST_NAME("lastName", true),
  ;

  private final String attributeName;
  private final boolean removable;

  KeycloakProvidedUserAttribute(String attributeName, boolean removable) {
    this.attributeName = attributeName;
    this.removable = removable;
  }

  /**
   * Returns the attribute's name in the user profile.
   *
   * @return the attribute name as Keycloak spells it
   */
  public String getAttributeName() {
    return attributeName;
  }

  /**
   * Keycloak answers a user profile without {@code username} or {@code email} with HTTP 400.
   *
   * @return {@code true} if the attribute may be removed from the user profile
   */
  public boolean isRemovable() {
    return removable;
  }
}
