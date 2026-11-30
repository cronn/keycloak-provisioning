package de.cronn.keycloak.provisioning;

import java.time.Duration;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.function.Consumer;
import org.apache.commons.lang3.Validate;
import org.keycloak.representations.idm.RealmRepresentation;

/**
 * Realm-level settings for an application realm, as a plain builder. Hardens what Keycloak leaves
 * open: a password policy, a 5 minute idle and 1 hour maximum session, brute-force protection,
 * events, security headers and its built-in clients. Anything not modelled — locales, theme, SMTP,
 * WebAuthn — is left to {@link Builder#realmCustomizer(Consumer)}.
 *
 * <p>The realm's <em>content</em> (roles, groups, clients, scopes) is deliberately not part of
 * this: it belongs to the project, and is provisioned by calling {@link RealmManager} directly.
 */
public final class AppRealmConfig {

  private final String realmName;
  private final String displayName;
  private final SslRequired sslRequired;
  private final String passwordPolicy;
  private final List<BuiltInClientConfig> builtInClients;
  private final boolean bruteForceProtected;
  private final boolean eventsEnabled;
  private final Duration eventsExpiration;
  private final boolean adminEventsEnabled;
  private final Duration adminEventsExpiration;
  private final Duration sessionIdleTimeout;
  private final Duration sessionMaxLifespan;
  private final Duration accessTokenLifespan;
  private final Map<SecurityHeader, String> securityHeaders;
  private final Consumer<RealmRepresentation> realmCustomizer;

  private AppRealmConfig(Builder builder) {
    this.realmName = Validate.notBlank(builder.realmName);
    this.displayName = builder.displayName == null ? builder.realmName : builder.displayName;
    this.sslRequired = builder.sslRequired == null ? SslRequired.EXTERNAL : builder.sslRequired;
    this.passwordPolicy =
        builder.passwordPolicy == null ? PasswordPolicy.DEFAULT : builder.passwordPolicy;
    this.builtInClients = BuiltInClientConfig.mergeOverDefaults(builder.builtInClients);
    this.bruteForceProtected = builder.bruteForceProtected;
    this.eventsEnabled = builder.eventsEnabled;
    this.eventsExpiration =
        builder.eventsExpiration == null
            ? EventRetention.DEFAULT_EVENTS_EXPIRATION
            : builder.eventsExpiration;
    this.adminEventsEnabled = builder.adminEventsEnabled;
    this.adminEventsExpiration =
        builder.adminEventsExpiration == null
            ? EventRetention.DEFAULT_ADMIN_EVENTS_EXPIRATION
            : builder.adminEventsExpiration;
    this.sessionIdleTimeout =
        builder.sessionIdleTimeout == null ? Duration.ofMinutes(5) : builder.sessionIdleTimeout;
    this.sessionMaxLifespan =
        builder.sessionMaxLifespan == null ? Duration.ofHours(1) : builder.sessionMaxLifespan;
    this.accessTokenLifespan = builder.accessTokenLifespan;
    this.securityHeaders = SecurityHeader.mergeOverDefaults(builder.securityHeaders);
    this.realmCustomizer = builder.realmCustomizer == null ? realm -> {} : builder.realmCustomizer;
  }

  /**
   * Starts building the configuration of a realm.
   *
   * @param realmName the realm's name
   * @return a new builder
   */
  public static Builder builder(String realmName) {
    return new Builder(realmName);
  }

  /**
   * Returns the realm's name.
   *
   * @return the realm name
   */
  public String realmName() {
    return realmName;
  }

  /**
   * Returns the realm's display name.
   *
   * @return the display name, the realm name unless overridden
   */
  public String displayName() {
    return displayName;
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
   * Returns the password policy.
   *
   * @return the password policy, {@link PasswordPolicy#DEFAULT} unless overridden
   */
  public String passwordPolicy() {
    return passwordPolicy;
  }

  /**
   * Returns the built-in client configurations, merged over the defaults.
   *
   * @return one entry per configured built-in client
   */
  public List<BuiltInClientConfig> builtInClients() {
    return builtInClients;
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
   * Returns whether login and other end-user events are recorded.
   *
   * @return {@code true} unless disabled
   */
  public boolean eventsEnabled() {
    return eventsEnabled;
  }

  /**
   * {@link Duration#ZERO} means events never expire.
   *
   * @return the expiration
   */
  public Duration eventsExpiration() {
    return eventsExpiration;
  }

  /**
   * Returns whether changes made through the admin API are recorded.
   *
   * @return {@code true} unless disabled
   */
  public boolean adminEventsEnabled() {
    return adminEventsEnabled;
  }

  /**
   * {@link Duration#ZERO} means admin events never expire.
   *
   * @return the expiration
   */
  public Duration adminEventsExpiration() {
    return adminEventsExpiration;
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
   * Null means Keycloak's default of five minutes.
   *
   * @return the lifespan, or null
   */
  public Duration accessTokenLifespan() {
    return accessTokenLifespan;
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
   * Returns the customizer applied last to the realm representation.
   *
   * @return the customizer, a no-op unless set
   */
  public Consumer<RealmRepresentation> realmCustomizer() {
    return realmCustomizer;
  }

  /** Builder for {@link AppRealmConfig}. */
  public static final class Builder {

    private final String realmName;
    private String displayName;
    private SslRequired sslRequired;
    private String passwordPolicy;
    private List<BuiltInClientConfig> builtInClients;
    private boolean bruteForceProtected = true;
    private boolean eventsEnabled = true;
    private Duration eventsExpiration;
    private boolean adminEventsEnabled = true;
    private Duration adminEventsExpiration;
    private Duration sessionIdleTimeout;
    private Duration sessionMaxLifespan;
    private Duration accessTokenLifespan;
    private Map<SecurityHeader, String> securityHeaders;
    private Consumer<RealmRepresentation> realmCustomizer;

    private Builder(String realmName) {
      this.realmName = realmName;
    }

    /**
     * Defaults to the realm name.
     *
     * @param displayName the display name
     * @return this builder
     */
    public Builder displayName(String displayName) {
      this.displayName = displayName;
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
     * Merged over {@link BuiltInClientConfig#BUILT_IN_CLIENT_DEFAULTS} per client.
     *
     * @param builtInClients the per-client overrides
     * @return this builder
     */
    public Builder builtInClients(List<BuiltInClientConfig> builtInClients) {
      this.builtInClients = builtInClients;
      return this;
    }

    /**
     * Defaults to {@link PasswordPolicy#DEFAULT}; an empty string opts out.
     *
     * @param passwordPolicy the password policy string
     * @return this builder
     */
    public Builder passwordPolicy(String passwordPolicy) {
      this.passwordPolicy = passwordPolicy;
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
     * Login and other end-user events, Keycloak's {@code events}; it has them off.
     *
     * @param eventsEnabled whether to record events
     * @return this builder
     */
    public Builder eventsEnabled(boolean eventsEnabled) {
      this.eventsEnabled = eventsEnabled;
      return this;
    }

    /**
     * Defaults to 90 days; {@link Duration#ZERO} keeps events forever.
     *
     * @param eventsExpiration the retention duration
     * @return this builder
     */
    public Builder eventsExpiration(Duration eventsExpiration) {
      this.eventsExpiration = eventsExpiration;
      return this;
    }

    /**
     * Changes made through the admin API; Keycloak has them off.
     *
     * @param adminEventsEnabled whether to record admin events
     * @return this builder
     */
    public Builder adminEventsEnabled(boolean adminEventsEnabled) {
      this.adminEventsEnabled = adminEventsEnabled;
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
     * Sets the access token lifespan; unset keeps Keycloak's default of five minutes.
     *
     * @param accessTokenLifespan the lifespan
     * @return this builder
     */
    public Builder accessTokenLifespan(Duration accessTokenLifespan) {
      this.accessTokenLifespan = accessTokenLifespan;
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
     * Applied last, so it can override everything above and reach settings not modelled here.
     *
     * @param realmCustomizer the customizer
     * @return this builder
     */
    public Builder realmCustomizer(Consumer<RealmRepresentation> realmCustomizer) {
      this.realmCustomizer = Objects.requireNonNull(realmCustomizer);
      return this;
    }

    /**
     * Builds the configuration.
     *
     * @return the realm configuration
     */
    public AppRealmConfig build() {
      return new AppRealmConfig(this);
    }
  }
}
