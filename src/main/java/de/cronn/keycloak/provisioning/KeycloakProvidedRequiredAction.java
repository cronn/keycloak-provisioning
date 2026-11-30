package de.cronn.keycloak.provisioning;

/** Required actions Keycloak creates in every realm itself. */
public enum KeycloakProvidedRequiredAction {
  /** Requires the user to update the password. */
  UPDATE_PASSWORD("UPDATE_PASSWORD", "Update Password"),
  /** Requires the user to accept the terms and conditions. */
  TERMS_AND_CONDITIONS("TERMS_AND_CONDITIONS", "Terms and Conditions"),
  /** Requires the user to verify the email address. */
  VERIFY_EMAIL("VERIFY_EMAIL", "Verify Email"),
  /** Requires the user to update the email address. */
  UPDATE_EMAIL("UPDATE_EMAIL", "Update Email"),
  /** Requires the user to verify the profile. */
  VERIFY_PROFILE("VERIFY_PROFILE", "Verify Profile"),
  /** Requires the user to update the profile. */
  UPDATE_PROFILE("UPDATE_PROFILE", "Update Profile"),
  /** Updates the user's locale. */
  UPDATE_USER_LOCALE("update_user_locale", "Update User Locale"),
  /** Lets the user delete the account. */
  DELETE_ACCOUNT("delete_account", "Delete Account"),
  /** Lets the user delete a credential. */
  DELETE_CREDENTIAL("delete_credential", "Delete Credential"),
  /** Links an identity provider to the user. */
  IDP_LINK("idp_link", "Linking Identity Provider"),
  /** Requires the user to configure a one-time password. */
  CONFIGURE_TOTP("CONFIGURE_TOTP", "Configure OTP"),
  /** Requires the user to register a WebAuthn credential. */
  WEBAUTHN_REGISTER("webauthn-register", "Webauthn Register"),
  /** Requires the user to register a passwordless WebAuthn credential. */
  WEBAUTHN_REGISTER_PASSWORDLESS(
      "webauthn-register-passwordless", "Webauthn Register Passwordless"),
  /** Requires the user to set up recovery authentication codes. */
  CONFIGURE_RECOVERY_AUTHN_CODES("CONFIGURE_RECOVERY_AUTHN_CODES", "Recovery Authentication Codes"),
  ;

  private final String providerId;
  private final String displayName;

  /**
   * Creates a constant.
   *
   * @param providerId the required action's provider id (alias) in Keycloak
   * @param displayName the name Keycloak shows for it
   */
  KeycloakProvidedRequiredAction(String providerId, String displayName) {
    this.providerId = providerId;
    this.displayName = displayName;
  }

  /**
   * Returns the required action's provider id.
   *
   * @return the provider id
   */
  public String getProviderId() {
    return providerId;
  }

  /**
   * Returns the name Keycloak shows for the required action.
   *
   * @return the display name
   */
  public String getDisplayName() {
    return displayName;
  }
}
