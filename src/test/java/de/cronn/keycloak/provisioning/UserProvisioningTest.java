package de.cronn.keycloak.provisioning;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.assertj.core.api.Assertions.tuple;

import de.cronn.keycloak.provisioning.Change.Target;
import de.cronn.keycloak.provisioning.Change.Type;
import java.util.List;
import java.util.Map;
import java.util.stream.IntStream;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.keycloak.OAuth2Constants;
import org.keycloak.admin.client.Keycloak;
import org.keycloak.admin.client.KeycloakBuilder;
import org.keycloak.admin.client.resource.RoleMappingResource;
import org.keycloak.representations.idm.ClientRepresentation;
import org.keycloak.representations.idm.CredentialRepresentation;
import org.keycloak.representations.idm.GroupRepresentation;
import org.keycloak.representations.idm.RealmRepresentation;
import org.keycloak.representations.idm.RoleRepresentation;
import org.keycloak.representations.idm.UserRepresentation;

class UserProvisioningTest extends SharedKeycloakTest {

  private static final String PASSWORD = "Str0ng-P4ssw0rd!";
  private static final String LOGIN_CLIENT = "login";
  private static final String STAFF = ManagedNaming.standard().groupName("Staff").value();
  private static final String EDITORS = ManagedNaming.standard().groupName("Editors").value();
  private static final String READER = ManagedNaming.standard().roleName("reader").value();
  private static final String WRITER = ManagedNaming.standard().roleName("writer").value();
  private static final String USE = ManagedNaming.standard().roleName("use").value();
  private static final String ADMIN = ManagedNaming.standard().roleName("admin").value();

  @Test
  void createsTheConfiguredUsers() {
    withRealmManager(
        p -> p.provisionManagedUsers(List.of(user("system-alice"), user("system-bob"))));

    assertThat(usernames()).contains("system-alice", "system-bob");
  }

  @Test
  void provisionsUserFieldsOnUpdate() {
    UserRepresentation initial = user("system-alice");
    initial.setEnabled(true);
    initial.setEmailVerified(true);
    initial.setFirstName("Alice");
    withRealmManager(p -> p.provisionManagedUsers(List.of(initial)));

    UserRepresentation changed = user("system-alice");
    changed.setEnabled(false);
    changed.setEmailVerified(false);
    changed.setFirstName("Alicia");
    changed.setRequiredActions(List.of("UPDATE_PASSWORD"));
    withRealmManager(
        p ->
            assertThat(p.provisionManagedUsers(List.of(changed)).changes())
                .extracting(Change::target, Change::name, Change::type)
                .containsExactly(tuple(Target.USER, "system-alice", Type.UPDATED)));

    withRealmManager(this::validateUsers);
  }

  @Test
  void restoresKeycloaksDefaultsWhenDeclarationsAreRemoved() {
    UserRepresentation declared = user("system-alice");
    declared.setFirstName("Alice");
    declared.setEmailVerified(true);
    declared.setRequiredActions(List.of("UPDATE_PASSWORD"));
    withRealmManager(p -> p.provisionManagedUsers(List.of(declared)));

    withRealmManager(p -> p.provisionManagedUsers(List.of(user("system-alice"))));

    withRealmManager(this::validateUsers);
  }

  @Test
  void deletesUsersThatAreNoLongerConfigured() {
    withRealmManager(
        p -> p.provisionManagedUsers(List.of(user("system-alice"), user("system-bob"))));

    withRealmManager(p -> p.provisionManagedUsers(List.of(user("system-alice"))));

    assertThat(usernames()).containsExactly("system-alice");
  }

  @Test
  void leavesUsersWithoutThePrefixAlone() {
    UserRepresentation unmanaged = user("carol");
    adminClient().realm(REALM).users().create(unmanaged).close();

    withRealmManager(p -> p.provisionManagedUsers(List.of(user("system-alice"))));

    assertThat(usernames()).containsExactlyInAnyOrder("carol", "system-alice");
  }

  @Test
  void leavesAUserAloneWhoseOtherFieldsStartWithThePrefix() {
    UserRepresentation dave = user("dave");
    dave.setFirstName("system-dave");
    dave.setEmail("system-dave@example.com");
    adminClient().realm(REALM).users().create(dave).close();

    withRealmManager(p -> p.provisionManagedUsers(List.of()));

    assertThat(usernames()).containsExactly("dave");
  }

  @Test
  void seesManagedUsersBeyondTheFirstPage() {
    List<UserRepresentation> users =
        IntStream.rangeClosed(1, 101).mapToObj(i -> user("system-user-%03d".formatted(i))).toList();
    withRealmManager(p -> p.provisionManagedUsers(users));

    withRealmManager(p -> assertChangesNothing(() -> p.provisionManagedUsers(users)));
  }

  @Test
  void rejectsAUserWithoutThePrefix() {
    assertThatThrownBy(() -> withRealmManager(p -> p.provisionManagedUsers(List.of(user("carol")))))
        .isInstanceOf(KeycloakException.class)
        .hasMessageContaining("carol")
        .hasMessageContaining("system-");

    assertThat(usernames()).doesNotContain("carol");
  }

  @Test
  void sendsNoWritesWhenRerunUnchanged() {
    withRealmManager(p -> p.provisionManagedUsers(List.of(user("system-alice"))));

    withRealmManager(
        p -> assertChangesNothing(() -> p.provisionManagedUsers(List.of(user("system-alice")))));
  }

  @Test
  void ignoresTheOrderOfAttributeValues() {
    withRealmManager(
        rm ->
            rm.provisionUserProfile(
                UserProfileConfig.builder()
                    .attributes(List.of(UserProfileConfig.AttributeConfig.builder("team").build()))
                    .userProfileCustomizer(
                        config -> config.getAttribute("team").setMultivalued(true))
                    .build()));
    withRealmManager(p -> p.provisionManagedUsers(List.of(userInTeams("system-alice", "a", "b"))));

    withRealmManager(
        p ->
            assertChangesNothing(
                () -> p.provisionManagedUsers(List.of(userInTeams("system-alice", "b", "a")))));
    withRealmManager(this::validateUsers);
  }

  private static UserRepresentation userInTeams(String username, String... teams) {
    UserRepresentation user = user(username);
    user.setAttributes(Map.of("team", List.of(teams)));
    return user;
  }

  @Test
  void sendsNoWritesWhenAUserDeclaringNoEnabledFlagIsRerun() {
    UserRepresentation undeclared = user("system-alice");
    undeclared.setEnabled(null);
    withRealmManager(p -> p.provisionManagedUsers(List.of(undeclared)));

    withRealmManager(p -> assertChangesNothing(() -> p.provisionManagedUsers(List.of(undeclared))));
  }

  @Test
  void sendsOnlyThePasswordResetWhenRerunWithAPassword() {
    withRealmManager(p -> p.provisionManagedUsers(List.of(userWithPassword("system-alice"))));

    withRealmManager(
        p ->
            assertThat(
                    assertSendsOnlyWrites(
                            () ->
                                p.provisionManagedUsers(List.of(userWithPassword("system-alice"))),
                            "PUT /admin/realms/test/users/<id>/reset-password")
                        .changes())
                .extracting(Change::target, Change::name, Change::type)
                .containsExactly(tuple(Target.PASSWORD, "system-alice", Type.UPDATED)));
  }

  @Test
  void setsAPasswordThatCanBeUsedToLogIn() {
    withRealmManager(p -> p.provisionManagedUsers(List.of(userWithPassword("system-alice"))));

    assertThat(logIn("system-alice", PASSWORD)).isNotBlank();
  }

  @Test
  void setsANewUsersPasswordOnlyThroughItsCreation() {
    withRealmManager(
        p ->
            assertSendsOnlyWrites(
                () -> p.provisionManagedUsers(List.of(userWithPassword("system-alice"))),
                "POST /admin/realms/test/users"));
  }

  @Test
  void restoresAPasswordChangedOutOfBand() {
    withRealmManager(p -> p.provisionManagedUsers(List.of(userWithPassword("system-alice"))));
    adminClient()
        .realm(REALM)
        .users()
        .get(findUser("system-alice").getId())
        .resetPassword(password("Ch4nged-P4ssw0rd!"));

    withRealmManager(p -> p.provisionManagedUsers(List.of(userWithPassword("system-alice"))));

    assertThat(logIn("system-alice", PASSWORD)).isNotBlank();
  }

  /** Both reject a password reset to the current value, so a rerun could never re-apply it. */
  @ParameterizedTest
  @ValueSource(strings = {"passwordHistory(3)", "passwordAge(1)"})
  void rejectsPasswordsUnderAPolicyThatForbidsReusingThem(String policy) {
    RealmRepresentation realm = adminClient().realm(REALM).toRepresentation();
    realm.setPasswordPolicy("length(8) and " + policy);
    adminClient().realm(REALM).update(realm);

    assertThatThrownBy(
            () ->
                withRealmManager(
                    p -> p.provisionManagedUsers(List.of(userWithPassword("system-alice")))))
        .isInstanceOf(KeycloakException.class)
        .hasMessageContaining(policy.substring(0, policy.indexOf('(')));
    assertThat(usernames()).doesNotContain("system-alice");

    withRealmManager(p -> p.provisionManagedUsers(List.of(user("system-bob"))));
    assertThat(usernames()).contains("system-bob");
  }

  /** Keycloak's reset-password endpoint ignores the type and stores any value as the password. */
  @Test
  void rejectsCredentialsOtherThanPasswords() {
    UserRepresentation withOtp = user("system-alice");
    CredentialRepresentation otp = new CredentialRepresentation();
    otp.setType(CredentialRepresentation.TOTP);
    otp.setValue("123456");
    withOtp.setCredentials(List.of(otp));

    assertThatThrownBy(() -> withRealmManager(p -> p.provisionManagedUsers(List.of(withOtp))))
        .isInstanceOf(KeycloakException.class)
        .hasMessageContaining("otp");
    assertThat(usernames()).doesNotContain("system-alice");
  }

  @Test
  void rejectsAMixedCaseUsername() {
    assertThatThrownBy(
            () -> withRealmManager(p -> p.provisionManagedUsers(List.of(user("system-Alice")))))
        .isInstanceOf(IllegalArgumentException.class)
        .hasMessageContaining("lower-case")
        .hasMessageContaining("system-Alice");

    assertThat(usernames()).doesNotContain("system-alice");
  }

  /** Keycloak leaves service accounts out of the user listing, which is what protects them. */
  @Test
  void leavesServiceAccountUsersAlone() {
    ClientRepresentation serviceAccountClient = new ClientRepresentation();
    serviceAccountClient.setClientId("system-with-service-account");
    serviceAccountClient.setEnabled(true);
    serviceAccountClient.setPublicClient(false);
    serviceAccountClient.setServiceAccountsEnabled(true);
    withRealmManager(rm -> rm.provisionManagedClients(List.of(serviceAccountClient)));
    String serviceAccountId = serviceAccountUserId();

    withRealmManager(p -> p.provisionManagedUsers(List.of(user("system-alice"))));

    assertThat(serviceAccountUserId()).isEqualTo(serviceAccountId);
  }

  private String serviceAccountUserId() {
    String id =
        adminClient()
            .realm(REALM)
            .clients()
            .findByClientId("system-with-service-account")
            .getFirst()
            .getId();
    return adminClient().realm(REALM).clients().get(id).getServiceAccountUser().getId();
  }

  @Test
  void joinsTheDeclaredGroups() {
    createGroupsToJoin();

    withRealmManager(
        p ->
            assertSendsOnlyWrites(
                () -> p.provisionManagedUsers(List.of(userInGroups("system-alice"))),
                "POST /admin/realms/test/users",
                "PUT /admin/realms/test/users/<id>/groups/<id>",
                "PUT /admin/realms/test/users/<id>/groups/<id>"));

    withRealmManager(this::validateGroups);
  }

  /** A prefixed group below an unmanaged one counts as unmanaged. */
  @ParameterizedTest
  @ValueSource(strings = {"/Acme", "/Acme/[System] Hidden"})
  void rejectsAnUnmanagedGroupBeforeTheFirstWrite(String path) {
    createGroupsToJoin();
    GroupRepresentation hidden = new GroupRepresentation();
    hidden.setName("[System] Hidden");
    String acme = adminClient().realm(REALM).getGroupByPath("/Acme").getId();
    adminClient().realm(REALM).groups().group(acme).subGroup(hidden).close();
    UserRepresentation unmanagedGroup = user("system-alice");
    unmanagedGroup.setGroups(List.of("/" + STAFF, path));

    assertThatThrownBy(
            () -> withRealmManager(p -> p.provisionManagedUsers(List.of(unmanagedGroup))))
        .isInstanceOf(KeycloakException.class)
        .hasMessageContaining(path)
        .hasMessageContaining("system-alice")
        .hasMessageContaining("not managed");

    assertThat(usernames()).doesNotContain("system-alice");
  }

  @Test
  void leavesGroupsJoinedByHandOrByDefault() {
    createGroupsToJoin();
    String acme = adminClient().realm(REALM).getGroupByPath("/Acme").getId();
    adminClient().realm(REALM).addDefaultGroup(acme);

    UserRepresentation staffOnly = user("system-alice");
    staffOnly.setGroups(List.of("/" + STAFF));
    withRealmManager(
        p ->
            assertThat(p.provisionManagedUsers(List.of(staffOnly)).changes())
                .extracting(Change::target, Change::name, Change::parent, Change::type)
                .contains(
                    tuple(Target.GROUP_MEMBER, "system-alice", "/Acme", Type.REMOVED),
                    tuple(Target.GROUP_MEMBER, "system-alice", "/" + STAFF, Type.ADDED)));
    assertThat(groupPathsOf("system-alice")).containsExactly("/" + STAFF);

    adminClient().realm(REALM).users().get(findUser("system-alice").getId()).joinGroup(acme);
    withRealmManager(p -> p.provisionManagedUsers(List.of(user("system-alice"))));

    withRealmManager(this::validateGroups);
  }

  @Test
  void sendsNoWritesWhenAUserWithGroupsIsRerun() {
    createGroupsToJoin();
    withRealmManager(p -> p.provisionManagedUsers(List.of(userInGroups("system-alice"))));

    withRealmManager(
        p ->
            assertChangesNothing(
                () -> p.provisionManagedUsers(List.of(userInGroups("system-alice")))));
  }

  @Test
  void rejectsAnUnknownGroupBeforeTheFirstWrite() {
    UserRepresentation unknownGroup = user("system-alice");
    unknownGroup.setGroups(List.of("/No such group"));

    assertThatThrownBy(() -> withRealmManager(p -> p.provisionManagedUsers(List.of(unknownGroup))))
        .isInstanceOf(KeycloakException.class)
        .hasMessageContaining("/No such group")
        .hasMessageContaining("system-alice");

    assertThat(usernames()).doesNotContain("system-alice");
  }

  private void createGroupsToJoin() {
    withRealmManager(
        p ->
            p.provisionManagedGroups(
                List.of(
                    GroupConfig.builder(STAFF)
                        .subGroups(GroupConfig.builder(EDITORS).build())
                        .build())));
    GroupRepresentation acme = new GroupRepresentation();
    acme.setName("Acme");
    adminClient().realm(REALM).groups().add(acme).close();
  }

  private static UserRepresentation userInGroups(String username) {
    UserRepresentation user = user(username);
    user.setGroups(List.of("/" + STAFF, "/" + STAFF + "/" + EDITORS));
    return user;
  }

  private List<String> groupPathsOf(String username) {
    return adminClient().realm(REALM).users().get(findUser(username).getId()).groups().stream()
        .map(GroupRepresentation::getPath)
        .toList();
  }

  @Test
  void grantsTheDeclaredRealmAndClientRoles() {
    createRolesToGrant();

    withRealmManager(
        p ->
            assertSendsOnlyWrites(
                () -> p.provisionManagedUsers(List.of(userWithRoles("system-alice"))),
                "POST /admin/realms/test/users",
                "POST /admin/realms/test/users/<id>/role-mappings/realm",
                "POST /admin/realms/test/users/<id>/role-mappings/clients/<id>"));

    withRealmManager(this::validateUsers);
  }

  @Test
  void replacesRolesGrantedByHandAndKeepsTheDefaultRole() {
    createRolesToGrant();
    withRealmManager(p -> p.provisionManagedUsers(List.of(userWithRoles("system-alice"))));
    RoleMappingResource roles =
        adminClient().realm(REALM).users().get(findUser("system-alice").getId()).roles();
    roles.realmLevel().add(List.of(realmRole(WRITER)));
    roles.clientLevel(clientUuid("system-api")).add(List.of(clientRole("system-api", ADMIN)));

    UserRepresentation reduced = user("system-alice");
    reduced.setRealmRoles(List.of(READER));
    withRealmManager(
        p ->
            assertThat(p.provisionManagedUsers(List.of(reduced)).changes())
                .extracting(Change::target, Change::name, Change::parent, Change::type)
                .containsExactlyInAnyOrder(
                    tuple(Target.USER_REALM_ROLE, WRITER, "system-alice", Type.REMOVED),
                    tuple(
                        Target.USER_CLIENT_ROLE, "system-api:" + USE, "system-alice", Type.REMOVED),
                    tuple(
                        Target.USER_CLIENT_ROLE,
                        "system-api:" + ADMIN,
                        "system-alice",
                        Type.REMOVED)));

    withRealmManager(this::validateUsers);
  }

  @Test
  void sendsNoWritesWhenAUserWithRolesIsRerun() {
    createRolesToGrant();
    withRealmManager(p -> p.provisionManagedUsers(List.of(userWithRoles("system-alice"))));

    withRealmManager(
        p ->
            assertChangesNothing(
                () -> p.provisionManagedUsers(List.of(userWithRoles("system-alice")))));
  }

  @Test
  void rejectsAnUnknownRoleBeforeTheFirstWrite() {
    createRolesToGrant();
    UserRepresentation unknownRealmRole = user("system-alice");
    unknownRealmRole.setRealmRoles(List.of("no-such-role"));
    UserRepresentation unknownClientRole = user("system-alice");
    unknownClientRole.setClientRoles(Map.of("system-api", List.of("no-such-role")));

    assertThatThrownBy(
            () -> withRealmManager(p -> p.provisionManagedUsers(List.of(unknownRealmRole))))
        .isInstanceOf(KeycloakException.class)
        .hasMessageContaining("no-such-role")
        .hasMessageContaining("system-alice");
    assertThatThrownBy(
            () -> withRealmManager(p -> p.provisionManagedUsers(List.of(unknownClientRole))))
        .isInstanceOf(KeycloakException.class)
        .hasMessageContaining("no-such-role")
        .hasMessageContaining("system-api");

    assertThat(usernames()).doesNotContain("system-alice");
  }

  /** On-demand administration could delete or rename it under the user. */
  @Test
  void rejectsARoleProvisioningDoesNotKeepBeforeTheFirstWrite() {
    createRolesToGrant();
    RoleRepresentation buy = new RoleRepresentation();
    buy.setName("buy");
    adminClient().realm(REALM).clients().get(clientUuid("system-api")).roles().create(buy);
    UserRepresentation user = user("system-alice");
    user.setClientRoles(Map.of("system-api", List.of("buy")));

    assertThatThrownBy(() -> withRealmManager(p -> p.provisionManagedUsers(List.of(user))))
        .isInstanceOf(KeycloakException.class)
        .hasMessageContaining(
            "User 'system-alice' declares role 'buy' of client 'system-api', which provisioning"
                + " does not keep");

    assertThat(usernames()).doesNotContain("system-alice");
  }

  @Test
  void grantsKeycloaksOwnRoles() {
    UserRepresentation user = user("system-alice");
    user.setRealmRoles(List.of("offline_access"));
    user.setClientRoles(Map.of("realm-management", List.of("view-users")));

    withRealmManager(p -> p.provisionManagedUsers(List.of(user)));

    RoleMappingResource roles =
        adminClient().realm(REALM).users().get(findUser("system-alice").getId()).roles();
    assertThat(roles.realmLevel().listAll())
        .extracting(RoleRepresentation::getName)
        .contains("offline_access");
    assertThat(roles.clientLevel(clientUuid("realm-management")).listAll())
        .extracting(RoleRepresentation::getName)
        .containsExactly("view-users");
  }

  @Test
  void rejectsTheDefaultRole() {
    UserRepresentation withDefaultRole = user("system-alice");
    withDefaultRole.setRealmRoles(List.of("default-roles-" + REALM));

    assertThatThrownBy(
            () -> withRealmManager(p -> p.provisionManagedUsers(List.of(withDefaultRole))))
        .isInstanceOf(KeycloakException.class)
        .hasMessageContaining("default role");
  }

  private void createRolesToGrant() {
    for (String name : List.of(READER, WRITER)) {
      RoleRepresentation role = new RoleRepresentation();
      role.setName(name);
      adminClient().realm(REALM).roles().create(role);
    }
    ClientRepresentation api = new ClientRepresentation();
    api.setClientId("system-api");
    adminClient().realm(REALM).clients().create(api).close();
    for (String name : List.of(USE, ADMIN)) {
      RoleRepresentation role = new RoleRepresentation();
      role.setName(name);
      adminClient().realm(REALM).clients().get(clientUuid("system-api")).roles().create(role);
    }
  }

  private static UserRepresentation userWithRoles(String username) {
    UserRepresentation user = user(username);
    user.setRealmRoles(List.of(READER));
    user.setClientRoles(Map.of("system-api", List.of(USE)));
    return user;
  }

  private String clientUuid(String clientId) {
    return adminClient().realm(REALM).clients().findByClientId(clientId).getFirst().getId();
  }

  private RoleRepresentation realmRole(String name) {
    return adminClient().realm(REALM).roles().get(name).toRepresentation();
  }

  private RoleRepresentation clientRole(String clientId, String name) {
    return adminClient()
        .realm(REALM)
        .clients()
        .get(clientUuid(clientId))
        .roles()
        .get(name)
        .toRepresentation();
  }

  /** Keycloak lower-cases a stored email, so a mixed-case one is never what the realm holds. */
  @Test
  void rejectsAnEmailThatIsNotLowerCase() {
    UserRepresentation mixedCase = user("system-alice");
    mixedCase.setEmail("Alice@Example.com");

    assertThatThrownBy(() -> withRealmManager(p -> p.provisionManagedUsers(List.of(mixedCase))))
        .isInstanceOf(IllegalArgumentException.class)
        .hasMessageContaining("email")
        .hasMessageContaining("Alice@Example.com");

    assertThat(usernames()).doesNotContain("system-alice");
  }

  private static UserRepresentation user(String username) {
    UserRepresentation user = new UserRepresentation();
    user.setUsername(username);
    user.setEnabled(true);
    user.setEmail(username + "@example.com");
    return user;
  }

  /** The default user profile requires both names before a user can log in. */
  private static UserRepresentation userWithPassword(String username) {
    UserRepresentation user = user(username);
    user.setFirstName("First");
    user.setLastName("Last");
    user.setCredentials(List.of(password(PASSWORD)));
    return user;
  }

  private String logIn(String username, String password) {
    if (adminClient().realm(REALM).clients().findByClientId(LOGIN_CLIENT).isEmpty()) {
      ClientRepresentation client = new ClientRepresentation();
      client.setClientId(LOGIN_CLIENT);
      client.setPublicClient(true);
      client.setDirectAccessGrantsEnabled(true);
      adminClient().realm(REALM).clients().create(client).close();
    }
    try (Keycloak keycloak =
        KeycloakBuilder.builder()
            .serverUrl(serverUrl())
            .realm(REALM)
            .grantType(OAuth2Constants.PASSWORD)
            .clientId(LOGIN_CLIENT)
            .username(username)
            .password(password)
            .build()) {
      return keycloak.tokenManager().getAccessTokenString();
    }
  }

  private static CredentialRepresentation password(String value) {
    CredentialRepresentation credential = new CredentialRepresentation();
    credential.setType(CredentialRepresentation.PASSWORD);
    credential.setValue(value);
    credential.setTemporary(false);
    return credential;
  }

  private List<String> usernames() {
    return adminClient().realm(REALM).users().list(null, Integer.MAX_VALUE).stream()
        .map(UserRepresentation::getUsername)
        .toList();
  }

  private UserRepresentation findUser(String username) {
    return adminClient().realm(REALM).users().searchByUsername(username, true).getFirst();
  }
}
