package de.cronn.keycloak.provisioning;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.assertj.core.api.Assertions.tuple;

import de.cronn.keycloak.provisioning.Change.Target;
import de.cronn.keycloak.provisioning.Change.Type;
import jakarta.ws.rs.core.Response;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.keycloak.admin.client.CreatedResponseUtil;
import org.keycloak.admin.client.resource.RealmResource;
import org.keycloak.representations.idm.ClientRepresentation;
import org.keycloak.representations.idm.GroupRepresentation;
import org.keycloak.representations.idm.RoleRepresentation;
import org.keycloak.representations.idm.UserRepresentation;

class RoleProvisioningTest extends SharedKeycloakTest {

  private static final ManagedNaming NAMING = ManagedNaming.standard();

  private static final String API = "system-api";
  private static final String OTHER = "system-other";
  private static final String LEGACY = "legacy";
  private static final String REALM_MANAGEMENT = "realm-management";

  @BeforeEach
  void createClientsAndUnmanagedRoles() {
    createRealmRole("reader");
    createClient(API, false);
    createClient(OTHER, false);
    createClient(LEGACY, false);
    createClientRole(LEGACY, "use");
  }

  @Test
  void createsTheRolesWithTheirComposites() {
    withRealmManager(RoleProvisioningTest::provisionStaffRoles);

    withRealmManager(this::validateRealmRoles);
    withRealmManager(this::validateClientRoles);
  }

  @Test
  void reportsEveryWriteWithItsParent() {
    withRealmManager(
        rm ->
            assertThat(provisionStaffRoles(rm).changes())
                .extracting(Change::target, Change::name, Change::parent, Change::type)
                .containsExactly(
                    tuple(Target.ROLE, name("Admin"), null, Type.ADDED),
                    tuple(Target.ROLE, name("Employee"), null, Type.ADDED),
                    tuple(Target.ROLE, name("Holder"), null, Type.ADDED),
                    tuple(Target.ROLE, name("manage"), API, Type.ADDED),
                    tuple(Target.ROLE, name("use"), API, Type.ADDED),
                    tuple(Target.ROLE_REALM_COMPOSITE, name("Employee"), name("Admin"), Type.ADDED),
                    tuple(
                        Target.ROLE_CLIENT_COMPOSITE,
                        API + ":" + name("manage"),
                        name("Admin"),
                        Type.ADDED),
                    tuple(
                        Target.ROLE_REALM_COMPOSITE, name("Holder"), name("Employee"), Type.ADDED),
                    tuple(
                        Target.ROLE_REALM_COMPOSITE,
                        "offline_access",
                        name("Employee"),
                        Type.ADDED),
                    tuple(
                        Target.ROLE_CLIENT_COMPOSITE,
                        API + ":" + name("use"),
                        API + ":" + name("manage"),
                        Type.ADDED),
                    tuple(
                        Target.ROLE_CLIENT_COMPOSITE,
                        REALM_MANAGEMENT + ":view-users",
                        API + ":" + name("manage"),
                        Type.ADDED),
                    tuple(
                        Target.ROLE_REALM_COMPOSITE,
                        name("Holder"),
                        API + ":" + name("use"),
                        Type.ADDED)));
  }

  @Test
  void sendsNoWritesWhenRerunUnchanged() {
    withRealmManager(RoleProvisioningTest::provisionStaffRoles);

    withRealmManager(rm -> assertChangesNothing(() -> provisionStaffRoles(rm)));
  }

  @Test
  void ignoresTheOrderOfAttributeValues() {
    withRealmManager(rm -> rm.provisionManagedRoles(List.of(holderWithLevels("a", "b")), Map.of()));

    withRealmManager(
        rm ->
            assertChangesNothing(
                () -> rm.provisionManagedRoles(List.of(holderWithLevels("b", "a")), Map.of())));
  }

  private static RoleConfig holderWithLevels(String... levels) {
    return RoleConfig.builder(name("Holder")).attribute("level", levels).build();
  }

  @Test
  void deletesRolesNoLongerDeclared() {
    withRealmManager(RoleProvisioningTest::provisionStaffRoles);
    createClientRole(OTHER, name("view"));

    withRealmManager(
        rm ->
            assertThat(
                    rm.provisionManagedRoles(
                            List.of(RoleConfig.builder(name("Holder")).build()), Map.of())
                        .changes())
                .extracting(Change::target, Change::name, Change::parent, Change::type)
                .containsExactlyInAnyOrder(
                    tuple(Target.ROLE, name("Admin"), null, Type.REMOVED),
                    tuple(Target.ROLE, name("Employee"), null, Type.REMOVED),
                    tuple(Target.ROLE, name("manage"), API, Type.REMOVED),
                    tuple(Target.ROLE, name("use"), API, Type.REMOVED),
                    tuple(Target.ROLE, name("view"), OTHER, Type.REMOVED),
                    tuple(Target.ROLE, name("Holder"), null, Type.UPDATED)));

    withRealmManager(this::validateRealmRoles);
    withRealmManager(this::validateClientRoles);
  }

  /** Keycloak's own roles, {@code uma_protection} among them, carry no prefix. */
  @Test
  void neverTouchesARoleWithoutThePrefix() {
    createClient("system-authz", true);
    createClientRole(API, "use");
    createClientRole(LEGACY, name("legacy"));

    withRealmManager(
        rm -> assertChangesNothing(() -> rm.provisionManagedRoles(List.of(), Map.of())));

    withRealmManager(this::validateRealmRoles);
    withRealmManager(this::validateClientRoles);
  }

  @Test
  void removesDescriptionAndAttributesNoLongerDeclared() {
    withRealmManager(RoleProvisioningTest::provisionStaffRoles);

    List<RoleConfig> withoutDetails =
        List.of(admin(), employee(), RoleConfig.builder(name("Holder")).build());
    withRealmManager(
        rm ->
            assertThat(
                    rm.provisionManagedRoles(withoutDetails, Map.of(API, List.of(manage(), use())))
                        .changes())
                .extracting(Change::target, Change::name, Change::type)
                .containsExactly(tuple(Target.ROLE, name("Holder"), Type.UPDATED)));

    withRealmManager(this::validateRealmRoles);
  }

  @Test
  void replacesCompositesAddedByHand() {
    withRealmManager(RoleProvisioningTest::provisionStaffRoles);
    addComposites(
        realm().roles().get(name("Admin")).toRepresentation(),
        realm().roles().get("reader").toRepresentation(),
        clientRole(LEGACY, "use"));

    withRealmManager(RoleProvisioningTest::provisionStaffRoles);

    withRealmManager(this::validateRealmRoles);
  }

  /** Holder has no composites yet, so it becomes a composite role. */
  @Test
  void appliesChangedComposites() {
    withRealmManager(RoleProvisioningTest::provisionStaffRoles);

    List<RoleConfig> realmRoles =
        List.of(
            RoleConfig.builder(name("Admin"))
                .realmComposites("uma_authorization")
                .clientComposites(API, name("manage"))
                .build(),
            employee(),
            RoleConfig.builder(name("Holder"))
                .description("Holds plant variety rights")
                .attribute("level", "1")
                .clientComposites(REALM_MANAGEMENT, "view-users")
                .build());
    RoleConfig manage =
        RoleConfig.builder(name("manage")).clientComposites(API, name("use")).build();
    withRealmManager(
        rm ->
            assertThat(
                    rm.provisionManagedRoles(realmRoles, Map.of(API, List.of(manage, use())))
                        .changes())
                .extracting(Change::target, Change::name, Change::parent, Change::type)
                .containsExactlyInAnyOrder(
                    tuple(
                        Target.ROLE_REALM_COMPOSITE, name("Employee"), name("Admin"), Type.REMOVED),
                    tuple(
                        Target.ROLE_REALM_COMPOSITE,
                        "uma_authorization",
                        name("Admin"),
                        Type.ADDED),
                    tuple(
                        Target.ROLE_CLIENT_COMPOSITE,
                        REALM_MANAGEMENT + ":view-users",
                        name("Holder"),
                        Type.ADDED),
                    tuple(
                        Target.ROLE_CLIENT_COMPOSITE,
                        REALM_MANAGEMENT + ":view-users",
                        API + ":" + name("manage"),
                        Type.REMOVED)));

    withRealmManager(this::validateRealmRoles);
    withRealmManager(this::validateClientRoles);
  }

  @Test
  void allowsTheSameNameInTheRealmAndInSeveralClients() {
    List<RoleConfig> realmRoles =
        List.of(
            RoleConfig.builder(name("use"))
                .clientComposites(API, name("use"))
                .clientComposites(OTHER, name("use"))
                .build());
    List<RoleConfig> use = List.of(RoleConfig.builder(name("use")).build());
    Map<String, List<RoleConfig>> clientRoles = Map.of(API, use, OTHER, use);

    withRealmManager(rm -> rm.provisionManagedRoles(realmRoles, clientRoles));

    withRealmManager(
        rm -> assertChangesNothing(() -> rm.provisionManagedRoles(realmRoles, clientRoles)));
    withRealmManager(this::validateRealmRoles);
    withRealmManager(this::validateClientRoles);
  }

  @Test
  void takesADeletedRoleAwayFromItsUsersAndGroups() {
    withRealmManager(RoleProvisioningTest::provisionStaffRoles);
    RoleRepresentation admin = realm().roles().get(name("Admin")).toRepresentation();
    String userId = createUser("alice");
    realm().users().get(userId).roles().realmLevel().add(List.of(admin));
    String groupId = createGroup("Customers");
    realm().groups().group(groupId).roles().realmLevel().add(List.of(admin));

    withRealmManager(rm -> rm.provisionManagedRoles(List.of(), Map.of()));

    withRealmManager(this::validateUsers);
    withRealmManager(this::validateGroups);
  }

  @Test
  void rejectsARoleWithoutThePrefix() {
    List<RoleConfig> unprefixed = List.of(RoleConfig.builder("Admin").build());

    assertThatThrownBy(() -> withRealmManager(rm -> rm.provisionManagedRoles(unprefixed, Map.of())))
        .isInstanceOf(KeycloakException.class)
        .hasMessageContaining("'Admin'")
        .hasMessageContaining("[System] ");
  }

  @Test
  void rejectsARoleDeclaredTwice() {
    RoleConfig use = RoleConfig.builder(name("use")).build();
    Map<String, List<RoleConfig>> twice = Map.of(API, List.of(use, use));

    assertThatThrownBy(() -> withRealmManager(rm -> rm.provisionManagedRoles(List.of(), twice)))
        .isInstanceOf(IllegalArgumentException.class)
        .hasMessageContaining(API + ":" + name("use"));
  }

  @Test
  void rejectsTheRolesOfAnUnmanagedOrUnknownClient() {
    List<RoleConfig> use = List.of(RoleConfig.builder(name("use")).build());
    Map<String, List<RoleConfig>> unmanaged = Map.of(LEGACY, use);
    Map<String, List<RoleConfig>> unknown = Map.of("system-nobody", use);

    assertThatThrownBy(() -> withRealmManager(rm -> rm.provisionManagedRoles(List.of(), unmanaged)))
        .isInstanceOf(KeycloakException.class)
        .hasMessageContaining("'" + LEGACY + "'")
        .hasMessageContaining("managed clients");
    assertThatThrownBy(() -> withRealmManager(rm -> rm.provisionManagedRoles(List.of(), unknown)))
        .isInstanceOf(KeycloakException.class)
        .hasMessageContaining("system-nobody");
    assertThat(clientRoleNames(LEGACY)).containsExactly("use");
  }

  @Test
  void rejectsAnUnknownCompositeBeforeTheFirstWrite() {
    List<RoleConfig> unknownRealmRole =
        List.of(RoleConfig.builder(name("Admin")).realmComposites("no-such-role").build());
    List<RoleConfig> unknownClient =
        List.of(RoleConfig.builder(name("Admin")).clientComposites("system-nobody", "use").build());
    List<RoleConfig> unknownClientRole =
        List.of(RoleConfig.builder(name("Admin")).clientComposites(LEGACY, "no-such-role").build());

    assertThatThrownBy(
            () -> withRealmManager(rm -> rm.provisionManagedRoles(unknownRealmRole, Map.of())))
        .isInstanceOf(KeycloakException.class)
        .hasMessageContaining("no-such-role")
        .hasMessageContaining(name("Admin"));
    assertThatThrownBy(
            () -> withRealmManager(rm -> rm.provisionManagedRoles(unknownClient, Map.of())))
        .isInstanceOf(KeycloakException.class)
        .hasMessageContaining("system-nobody");
    assertThatThrownBy(
            () -> withRealmManager(rm -> rm.provisionManagedRoles(unknownClientRole, Map.of())))
        .isInstanceOf(KeycloakException.class)
        .hasMessageContaining(LEGACY + ":no-such-role");

    assertThat(realmRoleNames()).doesNotContain(name("Admin"));
  }

  @Test
  void rejectsAManagedCompositeThatIsNotDeclared() {
    createRealmRole(name("Orphan"));
    List<RoleConfig> roles =
        List.of(RoleConfig.builder(name("Admin")).realmComposites(name("Orphan")).build());

    assertThatThrownBy(() -> withRealmManager(rm -> rm.provisionManagedRoles(roles, Map.of())))
        .isInstanceOf(KeycloakException.class)
        .hasMessageContaining(name("Orphan"))
        .hasMessageContaining("not declared");

    assertThat(realmRoleNames()).contains(name("Orphan")).doesNotContain(name("Admin"));
  }

  /** Keycloak accepts both. */
  @Test
  void rejectsACycleBeforeTheFirstWrite() {
    List<RoleConfig> itself =
        List.of(RoleConfig.builder(name("Admin")).realmComposites(name("Admin")).build());
    List<RoleConfig> intoClient =
        List.of(RoleConfig.builder(name("Admin")).clientComposites(API, name("manage")).build());
    Map<String, List<RoleConfig>> backFromClient =
        Map.of(
            API,
            List.of(RoleConfig.builder(name("manage")).realmComposites(name("Admin")).build()));

    assertThatThrownBy(() -> withRealmManager(rm -> rm.provisionManagedRoles(itself, Map.of())))
        .isInstanceOf(KeycloakException.class)
        .hasMessageContaining(name("Admin") + " -> " + name("Admin"));
    assertThatThrownBy(
            () -> withRealmManager(rm -> rm.provisionManagedRoles(intoClient, backFromClient)))
        .isInstanceOf(KeycloakException.class)
        .hasMessageContaining(
            name("Admin") + " -> " + API + ":" + name("manage") + " -> " + name("Admin"));

    assertThat(realmRoleNames()).doesNotContain(name("Admin"));
  }

  /** On-demand administration could delete or rename them under the managed role. */
  @Test
  void rejectsAnUnmanagedCompositeThatIsNotKeycloaksOwn() {
    createClientRole(API, "buy");
    List<RoleConfig> realmRole =
        List.of(RoleConfig.builder(name("Admin")).realmComposites("reader").build());
    List<RoleConfig> unmanagedClientRole =
        List.of(RoleConfig.builder(name("Admin")).clientComposites(LEGACY, "use").build());
    List<RoleConfig> unprefixedRoleOfManagedClient =
        List.of(RoleConfig.builder(name("Admin")).clientComposites(API, "buy").build());

    assertThatThrownBy(() -> withRealmManager(rm -> rm.provisionManagedRoles(realmRole, Map.of())))
        .isInstanceOf(KeycloakException.class)
        .hasMessage(
            "Role '"
                + name("Admin")
                + "' declares composite 'reader', which provisioning does not keep: only managed"
                + " roles and Keycloak's own roles of the realm, of its own clients and of managed"
                + " clients can be referred to");
    assertThatThrownBy(
            () -> withRealmManager(rm -> rm.provisionManagedRoles(unmanagedClientRole, Map.of())))
        .isInstanceOf(KeycloakException.class)
        .hasMessageContaining("'" + LEGACY + ":use'")
        .hasMessageContaining("which provisioning does not keep");
    assertThatThrownBy(
            () ->
                withRealmManager(
                    rm -> rm.provisionManagedRoles(unprefixedRoleOfManagedClient, Map.of())))
        .isInstanceOf(KeycloakException.class)
        .hasMessageContaining("'" + API + ":buy'")
        .hasMessageContaining("which provisioning does not keep");

    assertThat(realmRoleNames()).doesNotContain(name("Admin"));
  }

  /** On-demand administration could delete the client, and its {@code uma_protection} with it. */
  @Test
  void rejectsUmaProtectionOfAnUnmanagedClient() {
    createClient("legacy-authz", true);
    List<RoleConfig> roles =
        List.of(
            RoleConfig.builder(name("Admin"))
                .clientComposites("legacy-authz", "uma_protection")
                .build());

    assertThatThrownBy(() -> withRealmManager(rm -> rm.provisionManagedRoles(roles, Map.of())))
        .isInstanceOf(KeycloakException.class)
        .hasMessageContaining(
            "Role '"
                + name("Admin")
                + "' declares composite 'legacy-authz:uma_protection', which provisioning does not"
                + " keep");

    assertThat(realmRoleNames()).doesNotContain(name("Admin"));
  }

  @Test
  void acceptsKeycloaksOwnRolesAsComposites() {
    createClient("system-authz", true);
    String defaultRole = realm().toRepresentation().getDefaultRole().getName();
    List<RoleConfig> roles =
        List.of(
            RoleConfig.builder(name("Admin"))
                .realmComposites("offline_access", "uma_authorization", defaultRole)
                .clientComposites("account", "manage-account")
                .clientComposites(REALM_MANAGEMENT, "view-users")
                .clientComposites("system-authz", "uma_protection")
                .build());

    withRealmManager(rm -> rm.provisionManagedRoles(roles, Map.of()));

    assertThat(
            realm().roles().get(name("Admin")).getRoleComposites().stream()
                .map(RoleRepresentation::getName))
        .containsExactlyInAnyOrder(
            "offline_access",
            "uma_authorization",
            defaultRole,
            "manage-account",
            "view-users",
            "uma_protection");
  }

  /** Declared in an order a create-and-compose-in-one-go would fail on: Admin names the rest. */
  private static ProvisioningResult provisionStaffRoles(RealmManager rm) {
    return rm.provisionManagedRoles(
        List.of(
            admin(),
            employee(),
            RoleConfig.builder(name("Holder"))
                .description("Holds plant variety rights")
                .attribute("level", "1")
                .build()),
        Map.of(API, List.of(manage(), use())));
  }

  private static RoleConfig admin() {
    return RoleConfig.builder(name("Admin"))
        .realmComposites(name("Employee"))
        .clientComposites(API, name("manage"))
        .build();
  }

  private static RoleConfig employee() {
    return RoleConfig.builder(name("Employee"))
        .realmComposites(name("Holder"), "offline_access")
        .build();
  }

  private static RoleConfig manage() {
    return RoleConfig.builder(name("manage"))
        .clientComposites(API, name("use"))
        .clientComposites(REALM_MANAGEMENT, "view-users")
        .build();
  }

  private static RoleConfig use() {
    return RoleConfig.builder(name("use")).realmComposites(name("Holder")).build();
  }

  private static String name(String unprefixed) {
    return NAMING.roleName(unprefixed).value();
  }

  private RealmResource realm() {
    return adminClient().realm(REALM);
  }

  private List<String> realmRoleNames() {
    return realm().roles().list().stream().map(RoleRepresentation::getName).toList();
  }

  private List<String> clientRoleNames(String clientId) {
    return realm().clients().get(clientUuid(clientId)).roles().list().stream()
        .map(RoleRepresentation::getName)
        .toList();
  }

  private String clientUuid(String clientId) {
    return realm().clients().findByClientId(clientId).getFirst().getId();
  }

  private RoleRepresentation clientRole(String clientId, String name) {
    return realm().clients().get(clientUuid(clientId)).roles().get(name).toRepresentation();
  }

  private void addComposites(RoleRepresentation role, RoleRepresentation... composites) {
    realm().rolesById().addComposites(role.getId(), List.of(composites));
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
