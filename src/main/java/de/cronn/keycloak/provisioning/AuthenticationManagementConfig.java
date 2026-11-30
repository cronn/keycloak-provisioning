package de.cronn.keycloak.provisioning;

import java.util.List;
import org.apache.commons.lang3.Validate;

/**
 * Which required actions should be registered and enabled/default in the realm. Call {@link
 * #builder()} and add the actions you want. All others will be unregistered.
 *
 * @param requiredActions the required actions to enable, in priority order
 */
public record AuthenticationManagementConfig(List<RequiredAction> requiredActions) {

  private AuthenticationManagementConfig(Builder builder) {
    this(builder.requiredActions);
  }

  /**
   * Leaves the realm's required actions as they are. An empty list means "not declared" here rather
   * than "remove them all", which is the one place this library departs from that convention:
   * Keycloak registers required actions of its own, and the alternative would unregister {@code
   * VERIFY_EMAIL} and friends for every realm that never configured any.
   *
   * @return a configuration that leaves required actions untouched
   */
  public static AuthenticationManagementConfig notConfigured() {
    return builder().build();
  }

  /**
   * Creates a builder for a configuration.
   *
   * @return a new builder with no required actions
   */
  public static Builder builder() {
    return new Builder();
  }

  /**
   * Returns the required actions to enable, in priority order.
   *
   * @return the required actions, never {@code null}
   * @see Builder#requiredActions
   */
  @Override
  public List<RequiredAction> requiredActions() {
    return requiredActions;
  }

  /**
   * A single required action to enable in the realm.
   *
   * @param providerId the Keycloak provider ID of the required action
   * @param displayName the name shown in the admin console; defaults to the provider ID if {@code
   *     null}
   * @param enabled whether the action is enabled
   * @param defaultAction whether the action is assigned to new users by default
   */
  public record RequiredAction(
      String providerId, String displayName, boolean enabled, boolean defaultAction) {

    /**
     * Validates the components and defaults the display name to the provider ID.
     *
     * @throws IllegalArgumentException if {@code providerId} is blank
     */
    public RequiredAction {
      Validate.notBlank(providerId);
      if (displayName == null) {
        displayName = providerId;
      }
    }

    /**
     * Creates a required action for one of the actions Keycloak provides.
     *
     * @param action the built-in required action
     * @param enabled whether the action is enabled
     * @param defaultAction whether the action is assigned to new users by default
     * @return the required action
     */
    public static RequiredAction of(
        KeycloakProvidedRequiredAction action, boolean enabled, boolean defaultAction) {
      return new RequiredAction(
          action.getProviderId(), action.getDisplayName(), enabled, defaultAction);
    }
  }

  /** Builder for {@link AuthenticationManagementConfig}. */
  public static final class Builder {
    private List<RequiredAction> requiredActions = List.of();

    private Builder() {}

    /**
     * Required actions to enable, in priority order (the first entry gets the highest priority,
     * i.e. runs first).
     *
     * @param requiredActions the required actions to enable
     * @return this builder
     */
    public Builder requiredActions(List<RequiredAction> requiredActions) {
      this.requiredActions = List.copyOf(requiredActions);
      return this;
    }

    /**
     * Builds the configuration.
     *
     * @return the configuration
     */
    public AuthenticationManagementConfig build() {
      return new AuthenticationManagementConfig(this);
    }
  }
}
