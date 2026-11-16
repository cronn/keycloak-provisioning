package de.cronn.keycloak.provisioning;

import de.cronn.keycloak.provisioning.Change.Target;
import jakarta.ws.rs.NotFoundException;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.stream.Collectors;
import org.keycloak.admin.client.resource.UserResource;
import org.keycloak.representations.idm.GroupRepresentation;

/**
 * Brings the group memberships of managed users to a declared set of groups, given by path such as
 * {@code /parent/child}. The declared groups are resolved up front, so an unknown or unmanaged one
 * fails before the caller's first write.
 */
final class GroupMemberships {

  private final RealmManager realmManager;
  private final ManagedNaming naming;
  private final Changes changes;
  private final Map<String, GroupRepresentation> resolved = new HashMap<>();

  GroupMemberships(RealmManager realmManager, Changes changes) {
    this.realmManager = realmManager;
    this.naming = realmManager.naming();
    this.changes = changes;
  }

  /**
   * @param owner the declaring user as error messages name it, e.g. {@code "User 'jane'"}
   */
  void resolve(String owner, List<String> paths) {
    for (String path : paths) {
      if (resolved.containsKey(path)) {
        continue;
      }
      GroupRepresentation group;
      try {
        group = realmManager.getRealmResource().getGroupByPath(path);
      } catch (NotFoundException e) {
        throw new KeycloakException(
            owner + " declares group '" + path + "', which does not exist", e);
      }
      assertGroupIsManaged(owner, path, group);
      resolved.put(path, group);
    }
  }

  void provision(UserResource user, String username, List<String> paths) {
    List<GroupRepresentation> declared = paths.stream().map(resolved::get).toList();
    Set<String> declaredIds =
        declared.stream().map(GroupRepresentation::getId).collect(Collectors.toSet());
    Set<String> currentIds = new HashSet<>();
    for (GroupRepresentation group : user.groups(0, Integer.MAX_VALUE, true)) {
      currentIds.add(group.getId());
      if (!declaredIds.contains(group.getId())) {
        changes.removed(Target.GROUP_MEMBER, username, group.getPath());
        user.leaveGroup(group.getId());
      }
    }
    for (GroupRepresentation group : declared) {
      if (!currentIds.contains(group.getId())) {
        changes.added(Target.GROUP_MEMBER, username, group.getPath());
        user.joinGroup(group.getId());
      }
    }
  }

  /**
   * A fresh Keycloak has no unmanaged groups. Every level is checked, since provisioning never
   * reaches a prefixed group below an unmanaged one.
   */
  private void assertGroupIsManaged(String owner, String path, GroupRepresentation group) {
    GroupRepresentation current = group;
    while (current != null) {
      if (!naming.isManaged(current)) {
        throw new KeycloakException(
            owner
                + " declares group '"
                + path
                + "', which is not managed: a provisioned user can only join provisioned groups,"
                + " whose names carry the prefix '"
                + naming.prefix(ManagedNaming.ManagedEntity.GROUP)
                + "' at every level");
      }
      current =
          current.getParentId() == null
              ? null
              : realmManager.getGroupResource(current.getParentId()).toRepresentation();
    }
  }
}
