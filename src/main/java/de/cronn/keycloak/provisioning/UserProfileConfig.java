package de.cronn.keycloak.provisioning;

import java.util.EnumSet;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.function.Consumer;
import org.apache.commons.lang3.Validate;
import org.keycloak.representations.userprofile.config.UPConfig;

/**
 * The full, authoritative declaration of the realm's user-profile attributes: which are required,
 * who may view/edit them, which group they belong to, and which validation rules apply, per {@link
 * UserProfileRole}. Call {@link #builder()} and declare every attribute the realm should have;
 * attributes not declared here (and not one of the built-in defaults below) are removed from
 * Keycloak on the next provisioning run.
 *
 * <p>{@code username}, {@code email}, {@code firstName} and {@code lastName} are always included
 * via built-in defaults, so a caller can never accidentally remove Keycloak's own required
 * attributes; declare any of them explicitly to override the built-in values.
 */
public final class UserProfileConfig {

  /**
   * The attributes that are always declared: {@code username}, {@code email}, {@code firstName} and
   * {@code lastName}, with Keycloak's default settings.
   */
  public static final List<AttributeConfig> BUILT_IN_ATTRIBUTES =
      List.of(
          AttributeConfig.defaultUsernameBuilder().build(),
          AttributeConfig.defaultEmailBuilder().build(),
          AttributeConfig.defaultFirstNameBuilder().build(),
          AttributeConfig.defaultLastNameBuilder().build());

  private final List<AttributeConfig> attributes;
  private final Consumer<UPConfig> userProfileCustomizer;

  private UserProfileConfig(Builder builder) {
    this.attributes = mergeOverBuiltIns(builder.attributes, builder.removedBuiltInAttributes);
    this.userProfileCustomizer =
        builder.userProfileCustomizer == null ? upConfig -> {} : builder.userProfileCustomizer;
  }

  /**
   * Starts building a user profile configuration.
   *
   * @return a new builder
   */
  public static Builder builder() {
    return new Builder();
  }

  private static List<AttributeConfig> mergeOverBuiltIns(
      List<AttributeConfig> configured, Set<KeycloakProvidedUserAttribute> removed) {
    Map<String, AttributeConfig> merged = new LinkedHashMap<>();
    BUILT_IN_ATTRIBUTES.forEach(attribute -> merged.put(attribute.attributeName(), attribute));
    if (configured != null) {
      configured.forEach(attribute -> merged.put(attribute.attributeName(), attribute));
    }
    removed.forEach(attribute -> merged.remove(attribute.getAttributeName()));
    return List.copyOf(merged.values());
  }

  /**
   * Returns the attributes declared over the built-in ones.
   *
   * @return the attributes
   * @see Builder#attributes
   */
  public List<AttributeConfig> attributes() {
    return attributes;
  }

  /**
   * Returns the customizer applied last to the user profile configuration.
   *
   * @return the customizer
   * @see Builder#userProfileCustomizer
   */
  public Consumer<UPConfig> userProfileCustomizer() {
    return userProfileCustomizer;
  }

  /**
   * Keycloak's two predefined realm roles for administrative vs. ordinary access: an ordinary end
   * user, and an administrative user managed through the admin console. See {@code
   * UPAttributeRequired.roles} and {@code UPAttributePermissions.view}/{@code edit} in Keycloak's
   * user-profile configuration.
   */
  public enum UserProfileRole {
    /** An ordinary end user. */
    USER,
    /** An administrative user. */
    ADMIN;

    String keycloakRoleName() {
      return name().toLowerCase(Locale.ROOT);
    }
  }

  /**
   * Declares a single user-profile attribute: display name, which {@code UPGroup} it belongs to
   * (created automatically if it doesn't already exist), which roles it's required for, which roles
   * may view/edit it, and which validation rules apply.
   *
   * <p>Defaults if not set via {@link Builder}: {@code displayName} falls back to {@code
   * attributeName}; {@code requiredFor} defaults to nobody (not required); {@code viewableBy}
   * defaults to every {@link UserProfileRole}; {@code editableBy} defaults to admins only; {@code
   * validationRules} defaults to none; {@code group} defaults to {@code null} (no group).
   *
   * <p>A user can change an attribute they may edit in the account console, so an attribute that
   * reaches a token and is used for authorization must not be user-editable. An attribute users
   * fill in themselves needs {@code editableBy} set: Keycloak accepts one that is required for
   * users but not editable by them, and only rejects it when a user opens their profile.
   *
   * @param attributeName the attribute's name
   * @param displayName the display name or message key
   * @param group the {@code UPGroup} name, or {@code null} for none
   * @param requiredFor the roles the attribute is required for; {@code null} if for nobody
   * @param viewableBy the roles that may view the attribute
   * @param editableBy the roles that may edit the attribute
   * @param validationRules the validation rules, with distinct rule ids
   */
  public record AttributeConfig(
      String attributeName,
      String displayName,
      String group,
      Set<UserProfileRole> requiredFor,
      Set<UserProfileRole> viewableBy,
      Set<UserProfileRole> editableBy,
      List<ValidationRule> validationRules) {

    /** Applies the defaults described above and validates the attribute. */
    public AttributeConfig {
      Validate.notBlank(attributeName);
      displayName = displayName == null ? attributeName : displayName;
      // Using null instead of empty set is important for keycloak here!
      requiredFor = requiredFor == null || requiredFor.isEmpty() ? null : Set.copyOf(requiredFor);
      viewableBy =
          viewableBy == null ? EnumSet.allOf(UserProfileRole.class) : Set.copyOf(viewableBy);
      editableBy = editableBy == null ? EnumSet.of(UserProfileRole.ADMIN) : Set.copyOf(editableBy);
      validationRules = validationRules == null ? List.of() : List.copyOf(validationRules);
      assertValidationRuleIdsAreDistinct(attributeName, validationRules);
    }

    /** Keycloak keys an attribute's validations by rule id, so a repeat would silently win. */
    private static void assertValidationRuleIdsAreDistinct(
        String attributeName, List<ValidationRule> validationRules) {
      Set<String> seen = new LinkedHashSet<>();
      for (ValidationRule rule : validationRules) {
        Validate.isTrue(
            seen.add(rule.ruleId()),
            "Attribute '%s' declares the validation rule '%s' more than once",
            attributeName,
            rule.ruleId());
      }
    }

    /**
     * Starts building an attribute.
     *
     * @param attributeName the attribute's name
     * @return a new builder
     */
    public static Builder builder(String attributeName) {
      return new Builder(attributeName);
    }

    /**
     * Returns a builder preset with Keycloak's default {@code username} attribute.
     *
     * @return a new builder
     */
    public static Builder defaultUsernameBuilder() {
      return builder("username")
          .displayName("${username}")
          .editableBy(EnumSet.allOf(UserProfileRole.class))
          .validationRules(
              List.of(
                  new ValidationRule.Length(3, 255),
                  new ValidationRule.Custom("up-username-not-idn-homograph", Map.of()),
                  new ValidationRule.Custom("username-prohibited-characters", Map.of())));
    }

    /**
     * Returns a builder preset with Keycloak's default {@code email} attribute.
     *
     * @return a new builder
     */
    public static Builder defaultEmailBuilder() {
      return builder("email")
          .displayName("${email}")
          .requiredFor(EnumSet.allOf(UserProfileRole.class))
          .editableBy(EnumSet.allOf(UserProfileRole.class))
          .validationRules(
              List.of(
                  new ValidationRule.Custom("email", Map.of()),
                  new ValidationRule.Length(null, 255)));
    }

    /**
     * Returns a builder preset with Keycloak's default {@code firstName} attribute.
     *
     * @return a new builder
     */
    public static Builder defaultFirstNameBuilder() {
      return builder("firstName")
          .displayName("${firstName}")
          .editableBy(EnumSet.allOf(UserProfileRole.class))
          .validationRules(
              List.of(
                  new ValidationRule.Length(null, 255),
                  new ValidationRule.Custom("person-name-prohibited-characters", Map.of())));
    }

    /**
     * Returns a builder preset with Keycloak's default {@code lastName} attribute.
     *
     * @return a new builder
     */
    public static Builder defaultLastNameBuilder() {
      return builder("lastName")
          .displayName("${lastName}")
          .editableBy(EnumSet.allOf(UserProfileRole.class))
          .validationRules(
              List.of(
                  new ValidationRule.Length(null, 255),
                  new ValidationRule.Custom("person-name-prohibited-characters", Map.of())));
    }

    /** Builder for {@link AttributeConfig}. */
    public static final class Builder {
      private final String attributeName;
      private String displayName;
      private String group;
      private Set<UserProfileRole> requiredFor;
      private Set<UserProfileRole> viewableBy;
      private Set<UserProfileRole> editableBy;
      private List<ValidationRule> validationRules;

      private Builder(String attributeName) {
        this.attributeName = attributeName;
      }

      /**
       * Sets the display name; defaults to the attribute name.
       *
       * @param displayName the display name or a message key such as {@code ${email}}
       * @return this builder
       */
      public Builder displayName(String displayName) {
        this.displayName = displayName;
        return this;
      }

      /**
       * The {@code UPGroup} name this attribute belongs to; created automatically if missing.
       *
       * @param group the name of the group
       * @return this builder
       */
      public Builder group(String group) {
        this.group = group;
        return this;
      }

      /**
       * Sets the roles the attribute is required for; defaults to none.
       *
       * @param requiredFor the roles
       * @return this builder
       */
      public Builder requiredFor(Set<UserProfileRole> requiredFor) {
        this.requiredFor = requiredFor;
        return this;
      }

      /**
       * Sets the roles that may view the attribute; defaults to all roles.
       *
       * @param viewableBy the roles
       * @return this builder
       */
      public Builder viewableBy(Set<UserProfileRole> viewableBy) {
        this.viewableBy = viewableBy;
        return this;
      }

      /**
       * Sets the roles that may edit the attribute; defaults to admins only.
       *
       * @param editableBy the roles
       * @return this builder
       */
      public Builder editableBy(Set<UserProfileRole> editableBy) {
        this.editableBy = editableBy;
        return this;
      }

      /**
       * Sets the validation rules; defaults to none. Each rule id may occur only once.
       *
       * @param validationRules the rules
       * @return this builder
       */
      public Builder validationRules(List<ValidationRule> validationRules) {
        this.validationRules = validationRules;
        return this;
      }

      /**
       * Builds the attribute.
       *
       * @return the attribute configuration
       */
      public AttributeConfig build() {
        return new AttributeConfig(
            attributeName,
            displayName,
            group,
            requiredFor,
            viewableBy,
            editableBy,
            validationRules);
      }
    }
  }

  /**
   * A single user-profile attribute validation rule, serialized to the {@code Map<String,
   * Map<String, Object>>} shape expected by {@code UPAttribute.validations} (keyed by {@link
   * #ruleId()}).
   */
  public sealed interface ValidationRule {
    /**
     * Returns the Keycloak validator id, which keys the rule in the attribute's validations.
     *
     * @return the rule id
     */
    String ruleId();

    /**
     * Returns the validator's configuration as Keycloak expects it.
     *
     * @return the configuration
     */
    Map<String, Object> toMap();

    /**
     * Escape hatch for any Keycloak validator id not modeled by a dedicated record below.
     *
     * @param ruleId the Keycloak validator id
     * @param config the validator's configuration; empty if {@code null}
     */
    record Custom(String ruleId, Map<String, Object> config) implements ValidationRule {
      /** Validates the rule id and defaults a missing configuration to empty. */
      public Custom {
        Validate.notBlank(ruleId);
        config = config == null ? Map.of() : Map.copyOf(config);
      }

      @Override
      public Map<String, Object> toMap() {
        return config;
      }
    }

    /**
     * The {@code length} validator.
     *
     * @param min the minimum length, or {@code null} for none
     * @param max the maximum length, or {@code null} for none
     */
    record Length(Integer min, Integer max) implements ValidationRule {
      @Override
      public String ruleId() {
        return "length";
      }

      @Override
      public Map<String, Object> toMap() {
        if (min == null) {
          return Map.of("max", Objects.requireNonNull(max));
        } else if (max == null) {
          return Map.of("min", Objects.requireNonNull(min));
        } else {
          return Map.of("min", min, "max", max);
        }
      }
    }

    /**
     * The {@code pattern} validator.
     *
     * @param regex the regular expression the value has to match
     * @param errorMessageKey the message key shown on mismatch, or {@code null} for none
     */
    record Pattern(String regex, String errorMessageKey) implements ValidationRule {
      /** Validates that the regular expression is not blank. */
      public Pattern {
        Validate.notBlank(regex);
      }

      @Override
      public String ruleId() {
        return "pattern";
      }

      @Override
      public Map<String, Object> toMap() {
        return Map.of(
            "pattern", regex, "error-message", errorMessageKey == null ? "" : errorMessageKey);
      }
    }
  }

  /** Builder for {@link UserProfileConfig}. */
  public static final class Builder {
    private List<AttributeConfig> attributes;
    private Set<KeycloakProvidedUserAttribute> removedBuiltInAttributes = Set.of();
    private Consumer<UPConfig> userProfileCustomizer;

    private Builder() {}

    /**
     * Merged over {@link UserProfileConfig#BUILT_IN_ATTRIBUTES} by attribute name: a declared
     * attribute overrides its built-in default, the rest keep theirs. Use {@link
     * AttributeConfig#defaultEmailBuilder()} and friends as a basis when overriding one.
     *
     * @param attributes the attributes to declare
     * @return this builder
     */
    public Builder attributes(List<AttributeConfig> attributes) {
      this.attributes = attributes;
      return this;
    }

    /**
     * Drops built-in attributes rather than overriding them, applied after {@link
     * #attributes(List)} regardless of call order.
     *
     * @param attributes the built-in attributes to drop
     * @return this builder
     */
    public Builder withoutBuiltInAttributes(KeycloakProvidedUserAttribute... attributes) {
      Set<KeycloakProvidedUserAttribute> removed = Set.of(attributes);
      removed.forEach(
          attribute ->
              Validate.isTrue(
                  attribute.isRemovable(),
                  "Attribute '%s' cannot be removed: Keycloak requires it",
                  attribute.getAttributeName()));
      this.removedBuiltInAttributes = removed;
      return this;
    }

    /**
     * Applied last, after all other defaults, directly to the {@link UPConfig} that is about to be
     * saved. Use this to set anything not covered by a dedicated option above.
     *
     * @param userProfileCustomizer the customizer
     * @return this builder
     */
    public Builder userProfileCustomizer(Consumer<UPConfig> userProfileCustomizer) {
      this.userProfileCustomizer = userProfileCustomizer;
      return this;
    }

    /**
     * Builds the configuration.
     *
     * @return the user profile configuration
     */
    public UserProfileConfig build() {
      return new UserProfileConfig(this);
    }
  }
}
