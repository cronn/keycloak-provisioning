package de.cronn.keycloak.provisioning.differ;

import static de.cronn.keycloak.provisioning.differ.Declared.attributesOrDefault;

import java.util.List;
import java.util.Map;
import org.keycloak.representations.idm.RoleRepresentation;

/**
 * Diffs the roles of one container, the realm or a client. Composites are left out: an update
 * ignores them, so they are provisioned through their own endpoint.
 */
public class RoleRepresentationDiffer extends AbstractDiffer<RoleRepresentation> {

  /**
   * Returns the updater that copies the declared role properties from source to target.
   *
   * @return the role property updater
   */
  public static PropertyUpdater<RoleRepresentation> updater() {
    return (target, source) -> {
      target.setName(source.getName());
      // An update clears the description when sent null, like a group's.
      target.setDescription(source.getDescription());
      // An update replaces the whole map; only null leaves it untouched.
      target.setAttributes(
          attributesOrDefault(source.getAttributes(), target.getAttributes(), Map.of()));
      // composite is derived by Keycloak from the composites themselves.
    };
  }

  /**
   * Creates a differ for the roles of one container, matched by name.
   *
   * @param target the roles currently in Keycloak
   * @param source the declared roles
   */
  public RoleRepresentationDiffer(
      List<RoleRepresentation> target, List<RoleRepresentation> source) {
    super(target, source, updater(), RoleRepresentation::getName);
  }
}
