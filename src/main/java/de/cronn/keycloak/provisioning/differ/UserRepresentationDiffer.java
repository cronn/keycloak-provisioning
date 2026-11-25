package de.cronn.keycloak.provisioning.differ;

import static de.cronn.keycloak.provisioning.differ.Declared.attributesOrDefault;
import static de.cronn.keycloak.provisioning.differ.Declared.orDefault;
import static de.cronn.keycloak.provisioning.differ.Declared.orDefaultIgnoringOrder;
import static de.cronn.keycloak.provisioning.differ.Declared.orUnset;

import java.util.List;
import java.util.Map;
import org.keycloak.representations.idm.UserRepresentation;

/** Diffs users, matched by username. */
public class UserRepresentationDiffer extends AbstractDiffer<UserRepresentation> {
  /**
   * Returns the updater that copies the declared user properties from source to target.
   *
   * @return the user property updater
   */
  public static PropertyUpdater<UserRepresentation> updater() {
    return (target, source) -> {
      target.setUsername(source.getUsername());
      target.setFirstName(orUnset(source.getFirstName(), target.getFirstName()));
      target.setLastName(orUnset(source.getLastName(), target.getLastName()));
      target.setEmail(orUnset(source.getEmail(), target.getEmail()));
      target.setEmailVerified(orDefault(source.isEmailVerified(), target.isEmailVerified(), false));
      target.setEnabled(orDefault(source.isEnabled(), target.isEnabled(), false));
      target.setRequiredActions(
          orDefaultIgnoringOrder(
              source.getRequiredActions(), target.getRequiredActions(), List.of()));
      // An update replaces the attributes the user profile manages, so {} removes them all.
      target.setAttributes(
          attributesOrDefault(source.getAttributes(), target.getAttributes(), Map.of()));
      // Credentials are left out: Keycloak never returns their value, so a diff could not see a
      // change, so they are set through the reset-password endpoint instead.
    };
  }

  /**
   * Creates a differ for users.
   *
   * @param target the users currently in Keycloak
   * @param source the declared users
   */
  public UserRepresentationDiffer(
      List<UserRepresentation> target, List<UserRepresentation> source) {
    super(target, source, updater(), UserRepresentation::getUsername);
  }
}
