package de.cronn.keycloak.provisioning;

import java.util.Arrays;

/** Client scopes Keycloak creates in every realm itself. */
public enum KeycloakProvidedClientScope {
  /** The {@code acr} scope. */
  ACR("acr"),
  /** The {@code address} scope. */
  ADDRESS("address"),
  /** The SAML {@code AuthnContextClassRef} scope. */
  AUTHN_CONTEXT_CLASS_REF("AuthnContextClassRef"),
  /** The {@code basic} scope. */
  BASIC("basic"),
  /** The {@code email} scope. */
  EMAIL("email"),
  /** The {@code kc-admin-api} scope for the Admin API audience. */
  KC_ADMIN_API("kc-admin-api"),
  /** The {@code microprofile-jwt} scope. */
  MICROPROFILE_JWT("microprofile-jwt"),
  /** The {@code offline_access} scope. */
  OFFLINE_ACCESS("offline_access"),
  /** The {@code organization} scope. */
  ORGANIZATION("organization"),
  /** The {@code phone} scope. */
  PHONE("phone"),
  /** The {@code profile} scope. */
  PROFILE("profile"),
  /** The SAML {@code role_list} scope. */
  ROLE_LIST("role_list"),
  /** The {@code roles} scope. */
  ROLES("roles"),
  /** The {@code saml_organization} scope. */
  SAML_ORGANIZATION("saml_organization"),
  /** The {@code service_account} scope. */
  SERVICE_ACCOUNT("service_account"),
  /** The {@code web-origins} scope. */
  WEB_ORIGINS("web-origins"),
  ;

  private final String scopeName;

  /**
   * Creates a constant.
   *
   * @param scopeName the scope's name in Keycloak
   */
  KeycloakProvidedClientScope(String scopeName) {
    this.scopeName = scopeName;
  }

  /**
   * Returns the scope's name in Keycloak.
   *
   * @return the scope name
   */
  public String getScopeName() {
    return scopeName;
  }

  /**
   * Checks whether a client scope is one Keycloak provides itself.
   *
   * @param scopeName the scope name to check
   * @return {@code true} if Keycloak creates a scope with this name in every realm
   */
  public static boolean isKeycloakProvided(String scopeName) {
    return Arrays.stream(values()).anyMatch(scope -> scope.scopeName.equals(scopeName));
  }
}
