package de.cronn.keycloak.provisioning;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import jakarta.ws.rs.core.Response;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.function.Consumer;
import java.util.function.Function;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.keycloak.admin.client.CreatedResponseUtil;
import org.keycloak.admin.client.resource.RealmResource;
import org.keycloak.representations.idm.ClientRepresentation;
import org.keycloak.representations.idm.GroupRepresentation;
import org.keycloak.representations.idm.RoleRepresentation;
import org.keycloak.representations.idm.UserRepresentation;

class RoleAdministrationTest extends SharedKeycloakTest {

  private static final String ADMIN = ManagedNaming.standard().roleName("Admin").value();
  private static final String API = "system-api";
  private static final String LEGACY = "legacy";

  @BeforeEach
  void createClientsAndRoles() {
    createClient(API, false);
    createClient(LEGACY, false);
    withRealmManager(
        rm -> rm.provisionManagedRoles(List.of(RoleConfig.builder(ADMIN).build()), Map.of()));
    createRealmRole("reader");
    createClientRole(LEGACY, "use");
  }

  @Test
  void createsARealmRoleWithItsComposites() {
    String id =
        fromAdministration(
            roles ->
                roles.createRealmRole(
                    RoleConfig.builder("customer")
                        .description("A customer")
                        .attribute("tier", "gold")
                        .realmComposites("reader", ADMIN)
                        .clientComposites(LEGACY, "use")
                        .build()));

    assertThat(realm().rolesById().getRole(id).getName()).isEqualTo("customer");
    withRealmManager(this::validateRealmRoles);
  }

  @Test
  void createsRolesOfUnmanagedAndManagedClients() {
    withAdministration(roles -> roles.createClientRole(LEGACY, RoleConfig.builder("buy").build()));
    withAdministration(roles -> roles.createClientRole(API, RoleConfig.builder("buy").build()));

    withRealmManager(this::validateClientRoles);
  }

  @Test
  void provisioningLeavesARoleCreatedOnDemandAlone() {
    withAdministration(roles -> roles.createClientRole(API, RoleConfig.builder("buy").build()));
    withAdministration(roles -> roles.createRealmRole(RoleConfig.builder("customer").build()));

    withRealmManager(rm -> rm.provisionManagedRoles(List.of(), Map.of()));

    withRealmManager(this::validateRealmRoles);
    withRealmManager(this::validateClientRoles);
  }

  @Test
  void refusesToCreateARoleThatExists() {
    assertThatThrownBy(
            () ->
                withAdministration(
                    roles -> roles.createRealmRole(RoleConfig.builder("reader").build())))
        .isInstanceOf(KeycloakException.class)
        .hasMessage("Role 'reader' already exists");
    assertThatThrownBy(
            () ->
                withAdministration(
                    roles -> roles.createClientRole(LEGACY, RoleConfig.builder("use").build())))
        .isInstanceOf(KeycloakException.class)
        .hasMessage("Role 'legacy:use' already exists");
  }

  @Test
  void refusesAPrefixedName() {
    String prefixed = ManagedNaming.standard().roleName("Customer").value();

    assertThatThrownBy(
            () ->
                withAdministration(
                    roles -> roles.createRealmRole(RoleConfig.builder(prefixed).build())))
        .isInstanceOf(KeycloakException.class)
        .hasMessageContaining("carries the managed prefix");
    assertThatThrownBy(
            () ->
                withAdministration(
                    roles -> roles.createClientRole(LEGACY, RoleConfig.builder(prefixed).build())))
        .isInstanceOf(KeycloakException.class)
        .hasMessageContaining("carries the managed prefix");
    assertThatThrownBy(() -> withAdministration(roles -> roles.deleteRole(realmRoleId(ADMIN))))
        .isInstanceOf(KeycloakException.class)
        .hasMessageContaining("carries the managed prefix");
  }

  @Test
  void refusesKeycloaksOwnRoles() {
    String defaultRole = "default-roles-" + REALM;
    for (String name : List.of("offline_access", "uma_authorization", defaultRole)) {
      assertThatThrownBy(() -> withAdministration(roles -> roles.deleteRole(realmRoleId(name))))
          .isInstanceOf(KeycloakException.class)
          .hasMessage(
              "Role '" + name + "' is one of Keycloak's own and cannot be changed on demand");
    }

    createClient("billing", true);
    String umaProtection = clientRole("billing", "uma_protection").getId();
    assertThatThrownBy(() -> withAdministration(roles -> roles.deleteRole(umaProtection)))
        .isInstanceOf(KeycloakException.class)
        .hasMessageContaining("is one of Keycloak's own");
    assertThat(realmRoleNames()).contains("offline_access", "uma_authorization", defaultRole);
  }

  @Test
  void refusesRolesOfKeycloaksOwnClients() {
    assertThatThrownBy(
            () ->
                withAdministration(
                    roles ->
                        roles.createClientRole(
                            "realm-management", RoleConfig.builder("custom").build())))
        .isInstanceOf(KeycloakException.class)
        .hasMessage(
            "Roles of client 'realm-management' cannot be changed on demand: it is one of"
                + " Keycloak's own");
    String manageUsers = clientRole("realm-management", "manage-users").getId();
    assertThatThrownBy(() -> withAdministration(roles -> roles.deleteRole(manageUsers)))
        .isInstanceOf(KeycloakException.class)
        .hasMessageContaining("it is one of Keycloak's own");
  }

  @Test
  void renamesARoleByIdAndKeepsItsGrants() {
    String id =
        fromAdministration(roles -> roles.createRealmRole(RoleConfig.builder("customer").build()));
    String userId = createUser("alice");
    withAdministration(roles -> roles.grantRole(id, userId));

    withAdministration(
        roles -> roles.updateRole(id, RoleConfig.builder("client").description("Renamed").build()));

    assertThat(realm().rolesById().getRole(id).getName()).isEqualTo("client");
    withRealmManager(this::validateRealmRoles);
    withRealmManager(this::validateUsers);
  }

  @Test
  void bringsTheCompositesToTheDeclaredOnes() {
    String id =
        fromAdministration(
            roles ->
                roles.createRealmRole(
                    RoleConfig.builder("customer").realmComposites("reader").build()));
    realm()
        .rolesById()
        .addComposites(id, List.of(realm().roles().get("offline_access").toRepresentation()));

    withAdministration(
        roles ->
            roles.updateRole(
                id,
                RoleConfig.builder("customer")
                    .realmComposites(ADMIN)
                    .clientComposites(LEGACY, "use")
                    .build()));

    withRealmManager(this::validateRealmRoles);
  }

  @Test
  void sendsNoWritesWhenUpdatedUnchanged() {
    RoleConfig customer =
        RoleConfig.builder("customer")
            .description("A customer")
            .attribute("tier", "gold")
            .realmComposites("reader")
            .clientComposites(LEGACY, "use")
            .build();
    String id = fromAdministration(roles -> roles.createRealmRole(customer));

    withRealmManager(
        rm -> assertSendsNoWrites(() -> new RoleAdministration(rm).updateRole(id, customer)));
  }

  @Test
  void refusesARenameToANameThatIsTaken() {
    String id =
        fromAdministration(roles -> roles.createRealmRole(RoleConfig.builder("customer").build()));

    assertThatThrownBy(
            () ->
                withAdministration(
                    roles -> roles.updateRole(id, RoleConfig.builder("reader").build())))
        .isInstanceOf(KeycloakException.class)
        .hasMessage("Role 'reader' already exists");
  }

  @Test
  void refusesAnUnknownCompositeBeforeTheFirstWrite() {
    assertThatThrownBy(
            () ->
                withAdministration(
                    roles ->
                        roles.createRealmRole(
                            RoleConfig.builder("customer")
                                .clientComposites(LEGACY, "unknown")
                                .build())))
        .isInstanceOf(KeycloakException.class)
        .hasMessage("Role 'customer' declares composite 'legacy:unknown', which does not exist");
    assertThat(realmRoleNames()).doesNotContain("customer");
  }

  @Test
  void deletesARole() {
    String id =
        fromAdministration(
            roles -> roles.createClientRole(LEGACY, RoleConfig.builder("buy").build()));

    withAdministration(roles -> roles.deleteRole(id));

    withRealmManager(this::validateClientRoles);
  }

  @Test
  void grantsRealmAndClientRolesDirectly() {
    String userId = createUser("alice");

    withAdministration(roles -> roles.grantRole(realmRoleId(ADMIN), userId));
    withAdministration(roles -> roles.grantRole(clientRole(LEGACY, "use").getId(), userId));

    withRealmManager(this::validateUsers);
  }

  @Test
  void revokesRealmAndClientRolesGrantedDirectly() {
    String userId = createUser("alice");
    String use = clientRole(LEGACY, "use").getId();
    withAdministration(roles -> roles.grantRole(realmRoleId(ADMIN), userId));
    withAdministration(roles -> roles.grantRole(use, userId));

    withAdministration(roles -> roles.revokeRole(realmRoleId(ADMIN), userId));
    withAdministration(roles -> roles.revokeRole(use, userId));

    withRealmManager(this::validateUsers);
  }

  @Test
  void grantsAndRevokesStrictly() {
    String userId = createUser("alice");
    String reader = realmRoleId("reader");
    withAdministration(roles -> roles.grantRole(reader, userId));

    assertThatThrownBy(() -> withAdministration(roles -> roles.grantRole(reader, userId)))
        .isInstanceOf(KeycloakException.class)
        .hasMessage("User 'alice' already has role 'reader'");

    withAdministration(roles -> roles.revokeRole(reader, userId));
    assertThatThrownBy(() -> withAdministration(roles -> roles.revokeRole(reader, userId)))
        .isInstanceOf(KeycloakException.class)
        .hasMessage("User 'alice' has not been granted role 'reader' directly");
  }

  @Test
  void revokingLeavesARoleHeldThroughAGroupInEffect() {
    String userId = createUser("alice");
    String reader = realmRoleId("reader");
    String groupId = createGroup("readers");
    realm()
        .groups()
        .group(groupId)
        .roles()
        .realmLevel()
        .add(List.of(realm().rolesById().getRole(reader)));
    realm().users().get(userId).joinGroup(groupId);

    assertThatThrownBy(() -> withAdministration(roles -> roles.revokeRole(reader, userId)))
        .isInstanceOf(KeycloakException.class)
        .hasMessage("User 'alice' has not been granted role 'reader' directly");
  }

  @Test
  void refusesToGrantToAManagedUser() {
    String userId = createUser(ManagedNaming.standard().username("tester").value());

    assertThatThrownBy(
            () -> withAdministration(roles -> roles.grantRole(realmRoleId("reader"), userId)))
        .isInstanceOf(KeycloakException.class)
        .hasMessageContaining("carries the managed prefix");
  }

  @Test
  void findsAnyRole() {
    Optional<RoleRepresentation> admin = fromAdministration(roles -> roles.findRealmRole(ADMIN));
    Optional<RoleRepresentation> viewUsers =
        fromAdministration(roles -> roles.findClientRole("realm-management", "view-users"));
    Optional<RoleRepresentation> unknownClient =
        fromAdministration(roles -> roles.findClientRole("unknown", "view-users"));
    Optional<RoleRepresentation> reader =
        fromAdministration(roles -> roles.findRoleById(realmRoleId("reader")));

    assertThat(admin.map(RoleRepresentation::getName)).contains(ADMIN);
    assertThat(viewUsers).isPresent();
    assertThat(unknownClient).isEmpty();
    assertThat(reader).isPresent();
  }

  @Test
  void handlesASlashInARoleName() {
    String realmRole =
        fromAdministration(roles -> roles.createRealmRole(RoleConfig.builder("a/b").build()));
    String clientRole =
        fromAdministration(
            roles -> roles.createClientRole(LEGACY, RoleConfig.builder("c/d").build()));

    Optional<RoleRepresentation> foundRealmRole =
        fromAdministration(roles -> roles.findRealmRole("a/b"));
    Optional<RoleRepresentation> foundClientRole =
        fromAdministration(roles -> roles.findClientRole(LEGACY, "c/d"));

    assertThat(foundRealmRole.map(RoleRepresentation::getId)).contains(realmRole);
    assertThat(foundClientRole.map(RoleRepresentation::getId)).contains(clientRole);
  }

  private <T> T fromAdministration(Function<RoleAdministration, T> action) {
    Object[] result = new Object[1];
    withRealmManager(rm -> result[0] = action.apply(new RoleAdministration(rm)));
    @SuppressWarnings("unchecked")
    T typed = (T) result[0];
    return typed;
  }

  private void withAdministration(Consumer<RoleAdministration> action) {
    withRealmManager(rm -> action.accept(new RoleAdministration(rm)));
  }

  private RealmResource realm() {
    return adminClient().realm(REALM);
  }

  private List<String> realmRoleNames() {
    return realm().roles().list().stream().map(RoleRepresentation::getName).toList();
  }

  private String realmRoleId(String name) {
    return realm().roles().get(name).toRepresentation().getId();
  }

  private String clientUuid(String clientId) {
    return realm().clients().findByClientId(clientId).getFirst().getId();
  }

  private RoleRepresentation clientRole(String clientId, String name) {
    return realm().clients().get(clientUuid(clientId)).roles().get(name).toRepresentation();
  }

  private void createRealmRole(String name) {
    RoleRepresentation role = new RoleRepresentation();
    role.setName(name);
    realm().roles().create(role);
  }

  private void createClientRole(String clientId, String name) {
    RoleRepresentation role = new RoleRepresentation();
    role.setName(name);
    realm().clients().get(clientUuid(clientId)).roles().create(role);
  }

  private void createClient(String clientId, boolean authorizationServices) {
    ClientRepresentation client = new ClientRepresentation();
    client.setClientId(clientId);
    if (authorizationServices) {
      client.setPublicClient(false);
      client.setServiceAccountsEnabled(true);
      client.setAuthorizationServicesEnabled(true);
    }
    try (Response response = realm().clients().create(client)) {
      assertThat(response.getStatus()).isEqualTo(201);
    }
  }

  private String createGroup(String name) {
    GroupRepresentation group = new GroupRepresentation();
    group.setName(name);
    try (Response response = realm().groups().add(group)) {
      return CreatedResponseUtil.getCreatedId(response);
    }
  }

  private String createUser(String username) {
    UserRepresentation user = new UserRepresentation();
    user.setUsername(username);
    user.setEnabled(true);
    try (Response response = realm().users().create(user)) {
      return CreatedResponseUtil.getCreatedId(response);
    }
  }
}
