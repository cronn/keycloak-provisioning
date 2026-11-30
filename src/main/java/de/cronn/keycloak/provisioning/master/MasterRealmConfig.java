package de.cronn.keycloak.provisioning.master;

import de.cronn.keycloak.provisioning.AuthenticationManagementConfig;
import de.cronn.keycloak.provisioning.BuiltInClientConfig;
import de.cronn.keycloak.provisioning.EventRetention;
import de.cronn.keycloak.provisioning.KeycloakProvidedRequiredAction;
import de.cronn.keycloak.provisioning.PasswordPolicy;
import de.cronn.keycloak.provisioning.SecurityHeader;
import de.cronn.keycloak.provisioning.SslRequired;
import de.cronn.keycloak.provisioning.UserProfileConfig;
import java.time.Duration;
import java.util.Collection;
import java.util.Collections;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.function.Consumer;
import org.apache.commons.lang3.Validate;
import org.keycloak.representations.idm.RealmRepresentation;

/**
 * Master realm defaults, as a plain builder. Call {@link #builder(String, PermanentAdmin)} with the
 * mandatory frontend URL and permanent admin, override only what you need, and pass the result to
 * {@link MasterRealmProvisioner}.
 */
public final class MasterRealmConfig {

  private final String frontendUrl;
  private final PermanentAdmin permanentAdmin;
  private final Smtp smtp;
  private final String passwordPolicy;
  private final Duration sessionIdleTimeout;
  private final Duration sessionMaxLifespan;
  private final boolean bruteForceProtected;
  private final SslRequired sslRequired;
  private final Map<SecurityHeader, String> securityHeaders;
  private final List<BuiltInClientConfig> builtInClients;
  private final boolean deleteTemporaryAdmins;
  private final Duration eventsExpiration;
  private final Duration adminEventsExpiration;
  private final Set<String> defaultRoleComposites;
  private final UserProfileConfig userProfile;
  private final AuthenticationManagementConfig authenticationManagement;
  private final Consumer<RealmRepresentation> realmCustomizer;

  private MasterRealmConfig(Builder builder) {
    this.frontendUrl = Validate.notBlank(builder.frontendUrl);
    this.permanentAdmin = Objects.requireNonNull(builder.permanentAdmin);
    this.smtp = builder.smtp;
    this.passwordPolicy =
        builder.passwordPolicy == null ? PasswordPolicy.DEFAULT : builder.passwordPolicy;
    this.sessionIdleTimeout =
        builder.sessionIdleTimeout == null ? Duration.ofMinutes(5) : builder.sessionIdleTimeout;
    this.sessionMaxLifespan =
        builder.sessionMaxLifespan == null ? Duration.ofHours(1) : builder.sessionMaxLifespan;
    this.bruteForceProtected = builder.bruteForceProtected;
    this.sslRequired = builder.sslRequired == null ? SslRequired.EXTERNAL : builder.sslRequired;
    this.securityHeaders = SecurityHeader.mergeOverDefaults(builder.securityHeaders);
    this.builtInClients = BuiltInClientConfig.mergeOverDefaults(builder.builtInClients);
    this.deleteTemporaryAdmins = builder.deleteTemporaryAdmins;
    this.eventsExpiration =
        builder.eventsExpiration == null
            ? EventRetention.DEFAULT_EVENTS_EXPIRATION
            : builder.eventsExpiration;
    this.adminEventsExpiration =
        builder.adminEventsExpiration == null
            ? EventRetention.DEFAULT_ADMIN_EVENTS_EXPIRATION
            : builder.adminEventsExpiration;
    this.defaultRoleComposites =
        unmodifiableOrdered(
            builder.defaultRoleComposites == null
                ? defaultDefaultRoleComposites()
                : builder.defaultRoleComposites);
    this.userProfile =
        builder.userProfile == null ? UserProfileConfig.builder().build() : builder.userProfile;
    this.authenticationManagement =
        builder.authenticationManagement == null
            ? AuthenticationManagementConfig.notConfigured()
            : builder.authenticationManagement;
    this.realmCustomizer = builder.realmCustomizer == null ? realm -> {} : builder.realmCustomizer;
    validate();
  }

  /** Set.copyOf would drop the order these sets are declared in, which reaches log output. */
  private static Set<String> unmodifiableOrdered(Collection<String> values) {
    return Collections.unmodifiableSet(new LinkedHashSet<>(values));
  }

  private void validate() {
    if (permanentAdmin instanceof PermanentAdmin.Standard) {
      validateUpdatePasswordIsRegistered();
    }
  }

  /**
   * An empty required-action list leaves Keycloak's defaults (which enable {@code UPDATE_PASSWORD})
   * untouched, so only a non-empty list can drop it.
   */
  private void validateUpdatePasswordIsRegistered() {
    List<AuthenticationManagementConfig.RequiredAction> requiredActions =
        authenticationManagement.requiredActions();
    if (requiredActions.isEmpty()) {
      return;
    }
    String updatePassword = KeycloakProvidedRequiredAction.UPDATE_PASSWORD.getProviderId();
    boolean enabled =
        requiredActions.stream()
            .anyMatch(action -> action.providerId().equals(updatePassword) && action.enabled());
    Validate.isTrue(
        enabled,
        "permanentAdmin is a PermanentAdmin.Standard, whose initial password the user must change"
            + " on first login, but authenticationManagement() does not enable the UPDATE_PASSWORD"
            + " required action. Required actions missing from that list are unregistered, which"
            + " would silently keep the initial password in place forever.");
  }

  /**
   * Default role composites unless overridden via {@link Builder#defaultRoleComposites}.
   *
   * @return the default role names
   */
  public static Set<String> defaultDefaultRoleComposites() {
    return new LinkedHashSet<>(List.of("offline_access", "uma_authorization"));
  }

  /**
   * {@code permanentAdmin} is a constructor argument so that hardening a realm cannot leave it
   * without administrative access by omission; pass {@link PermanentAdmin#none()} to opt out.
   *
   * @param frontendUrl the frontend URL of the master realm
   * @param permanentAdmin the permanent administrator to create
   * @return a new builder
   */
  public static Builder builder(String frontendUrl, PermanentAdmin permanentAdmin) {
    return new Builder(frontendUrl, permanentAdmin);
  }

  /**
   * Returns the frontend URL of the master realm.
   *
   * @return the frontend URL
   */
  public String frontendUrl() {
    return frontendUrl;
  }

  /**
   * Returns the permanent administrator to create.
   *
   * @return the permanent admin
   * @see #builder(String, PermanentAdmin)
   */
  public PermanentAdmin permanentAdmin() {
    return permanentAdmin;
  }

  /**
   * Returns the SMTP server configuration.
   *
   * @return the SMTP configuration, or {@code null} if none is configured
   */
  public Smtp smtp() {
    return smtp;
  }

  /**
   * Returns the password policy.
   *
   * @return the password policy, {@link PasswordPolicy#DEFAULT} unless overridden
   */
  public String passwordPolicy() {
    return passwordPolicy;
  }

  /**
   * Returns the SSO session idle timeout.
   *
   * @return the timeout, five minutes unless overridden
   */
  public Duration sessionIdleTimeout() {
    return sessionIdleTimeout;
  }

  /**
   * Returns the SSO session maximum lifespan.
   *
   * @return the lifespan, one hour unless overridden
   */
  public Duration sessionMaxLifespan() {
    return sessionMaxLifespan;
  }

  /**
   * Returns whether brute force protection is enabled.
   *
   * @return {@code true} unless disabled
   */
  public boolean bruteForceProtected() {
    return bruteForceProtected;
  }

  /**
   * Returns for which requests the realm requires SSL.
   *
   * @return the SSL requirement, {@link SslRequired#EXTERNAL} unless overridden
   */
  public SslRequired sslRequired() {
    return sslRequired;
  }

  /**
   * Returns the browser security headers, merged over the defaults.
   *
   * @return the value of every header
   */
  public Map<SecurityHeader, String> securityHeaders() {
    return securityHeaders;
  }

  /**
   * Returns the configuration of the built-in clients.
   *
   * @return the built-in client configurations
   * @see Builder#builtInClients
   */
  public List<BuiltInClientConfig> builtInClients() {
    return builtInClients;
  }

  /**
   * Returns whether the temporary admins are deleted after provisioning.
   *
   * @return {@code true} if they are deleted
   * @see Builder#deleteTemporaryAdmins
   */
  public boolean deleteTemporaryAdmins() {
    return deleteTemporaryAdmins;
  }

  /**
   * Returns how long login events are kept.
   *
   * @return the expiration
   * @see Builder#eventsExpiration
   */
  public Duration eventsExpiration() {
    return eventsExpiration;
  }

  /**
   * Returns how long admin events are kept.
   *
   * @return the expiration
   * @see Builder#adminEventsExpiration
   */
  public Duration adminEventsExpiration() {
    return adminEventsExpiration;
  }

  /**
   * Returns the realm roles composed into the default role.
   *
   * @return the role names
   * @see Builder#defaultRoleComposites
   */
  public Set<String> defaultRoleComposites() {
    return defaultRoleComposites;
  }

  /**
   * User-profile attribute declarations. Defaults to Keycloak's built-in attributes (see {@link
   * UserProfileConfig}).
   *
   * @return the user profile configuration
   */
  public UserProfileConfig userProfile() {
    return userProfile;
  }

  /**
   * Required action configuration. Defaults to {@link
   * AuthenticationManagementConfig#notConfigured()}.
   *
   * @return the authentication management configuration
   */
  public AuthenticationManagementConfig authenticationManagement() {
    return authenticationManagement;
  }

  /**
   * Applied last, after all other defaults, directly to the {@link RealmRepresentation} that is
   * about to be saved. Use this to set anything not covered by a dedicated option above.
   *
   * @return the customizer
   */
  public Consumer<RealmRepresentation> realmCustomizer() {
    return realmCustomizer;
  }

  /**
   * Leave both {@code username} and {@code password} null for a relay that needs no credentials.
   *
   * @param from the sender address
   * @param host the SMTP host
   * @param port the SMTP port
   * @param sslEnabled whether to connect over SSL
   * @param startTls whether to upgrade the connection with STARTTLS
   * @param username the username, or {@code null} for none
   * @param password the password, or {@code null} for none
   */
  public record Smtp(
      String from,
      String host,
      int port,
      boolean sslEnabled,
      boolean startTls,
      String username,
      String password) {

    /**
     * Validates the mandatory fields and that username and password are given together or not at
     * all.
     */
    public Smtp {
      Validate.notBlank(from, "from must not be blank");
      Validate.notBlank(host, "host must not be blank");
      Validate.isTrue(
          (username == null) == (password == null),
          "username and password have to be given together, or neither");
    }
  }

  /** Builder for {@link MasterRealmConfig}. */
  public static final class Builder {
    private final String frontendUrl;
    private final PermanentAdmin permanentAdmin;
    private Smtp smtp;
    private String passwordPolicy;
    private Duration sessionIdleTimeout;
    private Duration sessionMaxLifespan;
    private boolean bruteForceProtected = true;
    private SslRequired sslRequired;
    private Map<SecurityHeader, String> securityHeaders;
    private List<BuiltInClientConfig> builtInClients;
    private boolean deleteTemporaryAdmins = true;
    private Duration eventsExpiration;
    private Duration adminEventsExpiration;
    private Set<String> defaultRoleComposites;
    private UserProfileConfig userProfile;
    private AuthenticationManagementConfig authenticationManagement;
    private Consumer<RealmRepresentation> realmCustomizer;

    private Builder(String frontendUrl, PermanentAdmin permanentAdmin) {
      this.frontendUrl = frontendUrl;
      this.permanentAdmin = permanentAdmin;
    }

    /**
     * Sets the SMTP server configuration.
     *
     * @param smtp the SMTP configuration
     * @return this builder
     */
    public Builder smtp(Smtp smtp) {
      this.smtp = smtp;
      return this;
    }

    /**
     * Sets the password policy; defaults to {@link PasswordPolicy#DEFAULT}.
     *
     * @param passwordPolicy the policy in Keycloak's string format
     * @return this builder
     */
    public Builder passwordPolicy(String passwordPolicy) {
      this.passwordPolicy = passwordPolicy;
      return this;
    }

    /**
     * Sets the SSO session idle timeout; defaults to five minutes.
     *
     * @param sessionIdleTimeout the timeout
     * @return this builder
     */
    public Builder sessionIdleTimeout(Duration sessionIdleTimeout) {
      this.sessionIdleTimeout = sessionIdleTimeout;
      return this;
    }

    /**
     * Sets the SSO session maximum lifespan; defaults to one hour.
     *
     * @param sessionMaxLifespan the lifespan
     * @return this builder
     */
    public Builder sessionMaxLifespan(Duration sessionMaxLifespan) {
      this.sessionMaxLifespan = sessionMaxLifespan;
      return this;
    }

    /**
     * Sets whether brute force protection is enabled; defaults to {@code true}.
     *
     * @param bruteForceProtected whether to enable it
     * @return this builder
     */
    public Builder bruteForceProtected(boolean bruteForceProtected) {
      this.bruteForceProtected = bruteForceProtected;
      return this;
    }

    /**
     * Sets for which requests SSL is required; defaults to {@link SslRequired#EXTERNAL}.
     *
     * @param sslRequired the SSL requirement
     * @return this builder
     */
    public Builder sslRequired(SslRequired sslRequired) {
      this.sslRequired = sslRequired;
      return this;
    }

    /**
     * Merged over {@link SecurityHeader#DEFAULT_VALUES} per header; an empty value sends no header.
     *
     * @param securityHeaders the header values by header
     * @return this builder
     */
    public Builder securityHeaders(Map<SecurityHeader, String> securityHeaders) {
      this.securityHeaders = securityHeaders;
      return this;
    }

    /**
     * Configuration for Keycloak's own clients, merged over {@link
     * BuiltInClientConfig#BUILT_IN_CLIENT_DEFAULTS} per client: a declared client overrides its
     * default, every other keeps it. A built-in mentioned by neither is provisioned to enabled.
     *
     * @param builtInClients the per-client overrides
     * @return this builder
     */
    public Builder builtInClients(List<BuiltInClientConfig> builtInClients) {
      this.builtInClients = builtInClients;
      return this;
    }

    /**
     * Whether {@link MasterRealmProvisioner#provision()} deletes the users marked {@code
     * is_temporary_admin} as its last step, after the permanent admin was created. Their
     * credentials are typically the well-known {@code KC_BOOTSTRAP_ADMIN_USERNAME}/{@code
     * KC_BOOTSTRAP_ADMIN_PASSWORD} values, so they should not outlive the initial setup. Default:
     * {@code true}.
     *
     * <p>Recovery is possible via {@code kc.sh bootstrap-admin user}, which needs access to the
     * Keycloak container and a password satisfying this realm's {@link #passwordPolicy} — a
     * non-compliant password fails with the misleading message {@code ERROR: Failed to start server
     * in (nonserver) mode}.
     *
     * <p>Independent of whether {@code admin-cli} is disabled: the admin console authenticates
     * through {@code security-admin-console}, so browser login keeps working either way.
     *
     * @param deleteTemporaryAdmins whether to delete them
     * @return this builder
     */
    public Builder deleteTemporaryAdmins(boolean deleteTemporaryAdmins) {
      this.deleteTemporaryAdmins = deleteTemporaryAdmins;
      return this;
    }

    /**
     * Defaults to 90 days; {@link Duration#ZERO} keeps login events forever.
     *
     * @param eventsExpiration the retention duration
     * @return this builder
     */
    public Builder eventsExpiration(Duration eventsExpiration) {
      this.eventsExpiration = eventsExpiration;
      return this;
    }

    /**
     * Defaults to 7 days; {@link Duration#ZERO} keeps admin events forever.
     *
     * @param adminEventsExpiration the retention duration
     * @return this builder
     */
    public Builder adminEventsExpiration(Duration adminEventsExpiration) {
      this.adminEventsExpiration = adminEventsExpiration;
      return this;
    }

    /**
     * Realm role names to compose into the realm's default role, i.e. granted to every user. The
     * full desired set: Keycloak's own {@code offline_access} and {@code uma_authorization} are the
     * default, and passing a list without them removes them from every user. Use {@link
     * #addDefaultRoleComposites(Collection)} to keep them.
     *
     * @param defaultRoleComposites the full desired set of role names
     * @return this builder
     */
    public Builder defaultRoleComposites(Collection<String> defaultRoleComposites) {
      this.defaultRoleComposites = new LinkedHashSet<>(defaultRoleComposites);
      return this;
    }

    /**
     * Adds role names to the default role composites, keeping the current set (initially the
     * Keycloak defaults).
     *
     * @param defaultRoleComposites the realm role names to add
     * @return this builder
     */
    public Builder addDefaultRoleComposites(Collection<String> defaultRoleComposites) {
      if (this.defaultRoleComposites == null) {
        this.defaultRoleComposites = defaultDefaultRoleComposites();
      }
      this.defaultRoleComposites.addAll(defaultRoleComposites);
      return this;
    }

    /**
     * Sets the user profile attribute declarations.
     *
     * @param userProfile the user profile configuration
     * @return this builder
     */
    public Builder userProfile(UserProfileConfig userProfile) {
      this.userProfile = userProfile;
      return this;
    }

    /**
     * Sets the authentication management (required actions and flows) configuration.
     *
     * @param authenticationManagement the configuration
     * @return this builder
     */
    public Builder authenticationManagement(
        AuthenticationManagementConfig authenticationManagement) {
      this.authenticationManagement = authenticationManagement;
      return this;
    }

    /**
     * Sets a customizer applied last to the realm representation about to be saved.
     *
     * @param realmCustomizer the customizer
     * @return this builder
     */
    public Builder realmCustomizer(Consumer<RealmRepresentation> realmCustomizer) {
      this.realmCustomizer = realmCustomizer;
      return this;
    }

    /**
     * Builds the configuration.
     *
     * @return the master realm configuration
     * @throws IllegalArgumentException if the configuration is invalid
     */
    public MasterRealmConfig build() {
      return new MasterRealmConfig(this);
    }
  }
}
