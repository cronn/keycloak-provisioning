package de.cronn.keycloak.provisioning;

import org.apache.commons.lang3.Validate;

/**
 * One step of an authentication flow, in the order it should run.
 *
 * <p>Modelled here rather than as Keycloak's {@code AuthenticationExecutionInfoRepresentation},
 * which is its <em>read</em> model: of that type's thirteen settable fields an execution update
 * writes only the requirement and the position, so declaring desired state with it invites setting
 * ten fields that do nothing. For the same reason there is no customizer — nothing else is
 * reachable. Use {@link RealmManager#getRealmResource()} for anything this does not cover.
 */
public sealed interface FlowExecution {

  /**
   * Returns how the execution is required.
   *
   * @return the requirement
   */
  Requirement requirement();

  /**
   * A step provided by an authenticator, named by its provider id.
   *
   * @param providerId the authenticator's provider id
   * @param requirement how the step is required; {@link Requirement#DISABLED} if {@code null}
   */
  record Authenticator(String providerId, Requirement requirement) implements FlowExecution {

    /**
     * Validates the provider id and defaults a missing requirement to {@link Requirement#DISABLED}.
     */
    public Authenticator {
      Validate.notBlank(providerId, "providerId must not be blank");
      requirement = requirement == null ? Requirement.DISABLED : requirement;
    }

    /**
     * Creates a disabled authenticator step.
     *
     * @param providerId the authenticator's provider id
     */
    public Authenticator(String providerId) {
      this(providerId, Requirement.DISABLED);
    }
  }

  /**
   * A nested flow, created by the entry that declares it — do not declare it to {@code
   * provisionFlows} as well, which would conflict.
   *
   * @param alias the nested flow's alias
   * @param description the nested flow's description; empty if {@code null}
   * @param requirement how the flow is required; {@link Requirement#DISABLED} if {@code null}
   */
  record SubFlow(String alias, String description, Requirement requirement)
      implements FlowExecution {

    /**
     * Validates the alias and defaults a missing description to empty and a missing requirement to
     * {@link Requirement#DISABLED}.
     */
    public SubFlow {
      Validate.notBlank(alias, "alias must not be blank");
      description = description == null ? "" : description;
      requirement = requirement == null ? Requirement.DISABLED : requirement;
    }

    /**
     * Creates a disabled sub-flow without description.
     *
     * @param alias the sub-flow's alias
     */
    public SubFlow(String alias) {
      this(alias, "", Requirement.DISABLED);
    }
  }

  /**
   * Which choices an authenticator actually accepts is up to the authenticator, so a rejected
   * combination only surfaces when Keycloak is asked.
   */
  enum Requirement {
    /** The execution must succeed. */
    REQUIRED,
    /** The execution is one of several alternatives, of which one has to succeed. */
    ALTERNATIVE,
    /** The execution is skipped. */
    DISABLED,
    /** The execution runs only if its conditions are met. */
    CONDITIONAL,
  }
}
