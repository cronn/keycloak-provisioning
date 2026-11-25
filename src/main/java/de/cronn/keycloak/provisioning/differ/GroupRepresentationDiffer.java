package de.cronn.keycloak.provisioning.differ;

import static de.cronn.keycloak.provisioning.differ.Declared.attributesOrDefault;

import java.util.List;
import java.util.Map;
import org.keycloak.representations.idm.GroupRepresentation;

/**
 * Diffs the groups of one level of the tree. Sub-groups and role mappings are left out: an update
 * ignores both, so {@code RealmManager} provisions them through their own endpoints.
 */
public class GroupRepresentationDiffer extends AbstractDiffer<GroupRepresentation> {

  /**
   * Returns the updater that copies the declared group properties from source to target.
   *
   * @return the group property updater
   */
  public static PropertyUpdater<GroupRepresentation> updater() {
    return (target, source) -> {
      target.setName(source.getName());
      // Unlike most fields, an update clears the description when sent null.
      target.setDescription(source.getDescription());
      // An update replaces the whole map; only null leaves it untouched.
      target.setAttributes(
          attributesOrDefault(source.getAttributes(), target.getAttributes(), Map.of()));
    };
  }

  /**
   * Creates a differ for the groups of one level, matched by name.
   *
   * @param target the groups currently in Keycloak
   * @param source the declared groups
   */
  public GroupRepresentationDiffer(
      List<GroupRepresentation> target, List<GroupRepresentation> source) {
    super(target, source, updater(), GroupRepresentation::getName);
  }
}
