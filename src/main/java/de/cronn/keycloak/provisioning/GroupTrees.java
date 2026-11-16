package de.cronn.keycloak.provisioning;

import de.cronn.keycloak.provisioning.Change.Target;
import de.cronn.keycloak.provisioning.ManagedNaming.ManagedEntity;
import de.cronn.keycloak.provisioning.differ.GroupRepresentationDiffer;
import de.cronn.keycloak.provisioning.differ.ToUpdate;
import jakarta.ws.rs.core.Response;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.function.Function;
import java.util.stream.Collectors;
import org.apache.commons.lang3.Validate;
import org.keycloak.admin.client.CreatedResponseUtil;
import org.keycloak.admin.client.resource.GroupResource;
import org.keycloak.representations.idm.GroupRepresentation;

/**
 * Writes group trees and their role mappings. Shared by the provisioning of managed groups and the
 * on-demand administration of unmanaged ones, which differ only in which side of the fence a name
 * has to be on.
 */
final class GroupTrees {

  private final RealmManager realmManager;
  private final boolean managed;
  private final Changes changes;
  private final RoleMappings roleMappings;

  /** Validates every name and resolves every declared role, before the caller's first write. */
  GroupTrees(
      RealmManager realmManager,
      boolean managed,
      List<GroupConfig> groups,
      String parentPath,
      Changes changes) {
    this.realmManager = realmManager;
    this.managed = managed;
    this.changes = changes;
    this.roleMappings =
        new RoleMappings(realmManager, changes, Target.GROUP_REALM_ROLE, Target.GROUP_CLIENT_ROLE);
    assertNames(groups, parentPath);
    resolveDeclaredRoles(groups, parentPath);
  }

  /**
   * Diffs one level of the tree by name and recurses into the declared groups. Of the existing
   * sub-groups only those on this side of the fence are diffed. Returns the ids of this level's
   * declared groups by name.
   */
  Map<String, String> provision(
      List<GroupRepresentation> existingGroups,
      List<GroupConfig> groups,
      String parentPath,
      Function<GroupRepresentation, Response> create) {
    GroupRepresentationDiffer differ =
        new GroupRepresentationDiffer(
            existingGroups, groups.stream().map(GroupTrees::toRepresentation).toList());

    Map<String, String> idsByName = new LinkedHashMap<>();
    existingGroups.forEach(group -> idsByName.put(group.getName(), group.getId()));
    for (GroupRepresentation group : differ.getElementsToAdd()) {
      changes.added(Target.GROUP, group.getName(), parentPath);
      try (Response response = create.apply(group)) {
        assertCreated(response, path(parentPath, group.getName()));
        idsByName.put(group.getName(), CreatedResponseUtil.getCreatedId(response));
      }
    }
    for (GroupRepresentation group : differ.getElementsToDelete()) {
      changes.removed(Target.GROUP, group.getName(), parentPath);
      realmManager.getGroupResource(group.getId()).remove();
    }
    for (ToUpdate<GroupRepresentation> update : differ.getElementsToUpdate()) {
      GroupRepresentation group = update.newState();
      changes.updated(Target.GROUP, group.getName(), parentPath, update.multiLineDiff());
      realmManager.getGroupResource(group.getId()).update(group);
    }

    Set<String> created =
        differ.getElementsToAdd().stream()
            .map(GroupRepresentation::getName)
            .collect(Collectors.toSet());
    for (GroupConfig group : groups) {
      boolean isNew = created.contains(group.name());
      GroupResource groupResource = realmManager.getGroupResource(idsByName.get(group.name()));
      String path = path(parentPath, group.name());
      provisionRoles(groupResource, isNew, group, path);
      provision(
          isNew ? List.of() : onThisSide(groupResource.getSubGroups(0, Integer.MAX_VALUE, false)),
          group.subGroups(),
          path,
          groupResource::subGroup);
    }
    return idsByName;
  }

  List<GroupRepresentation> onThisSide(List<GroupRepresentation> groups) {
    return groups.stream().filter(group -> isManaged(group.getName()) == managed).toList();
  }

  void provisionRoles(GroupResource groupResource, boolean isNew, GroupConfig group, String path) {
    roleMappings.provision(groupResource.roles(), isNew, roles(group), path, role -> false);
  }

  private static Set<RoleRef> roles(GroupConfig group) {
    return RoleRef.of(group.realmRoles(), group.clientRoles());
  }

  static GroupRepresentation toRepresentation(GroupConfig config) {
    GroupRepresentation group = new GroupRepresentation();
    group.setName(config.name());
    group.setDescription(config.description());
    group.setAttributes(config.attributes());
    return group;
  }

  static String path(String parentPath, String name) {
    return (parentPath == null ? "" : parentPath) + "/" + name;
  }

  private static void assertCreated(Response response, String path) {
    if (response.getStatus() == Response.Status.CONFLICT.getStatusCode()) {
      throw new KeycloakException("Group '" + path + "' already exists");
    }
    RealmManager.assertResponseIs201Created(response);
  }

  private boolean isManaged(String name) {
    return realmManager.naming().isManaged(ManagedEntity.GROUP, name);
  }

  /**
   * A managed group without the prefix would be created but never recognized as existing again, so
   * the next run would fail with a conflict; an unmanaged one with it would be deleted by the next
   * provisioning run.
   */
  private void assertNames(List<GroupConfig> groups, String parentPath) {
    Set<String> seen = new LinkedHashSet<>();
    for (GroupConfig group : groups) {
      String path = path(parentPath, group.name());
      if (isManaged(group.name()) != managed) {
        throw new KeycloakException(
            "Group '"
                + path
                + "' cannot be "
                + (managed ? "provisioned" : "created on demand")
                + ": its name must "
                + (managed ? "" : "not ")
                + "carry the configured prefix '"
                + realmManager.naming().prefix(ManagedEntity.GROUP)
                + "'.");
      }
      Validate.isTrue(seen.add(group.name()), "Group '%s' is declared more than once", path);
      assertNames(group.subGroups(), path);
    }
  }

  private void resolveDeclaredRoles(List<GroupConfig> groups, String parentPath) {
    for (GroupConfig group : groups) {
      String path = path(parentPath, group.name());
      roleMappings.resolve("Group '" + path + "'", roles(group));
      resolveDeclaredRoles(group.subGroups(), path);
    }
  }
}
