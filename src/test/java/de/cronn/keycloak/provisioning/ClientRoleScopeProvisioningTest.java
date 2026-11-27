package de.cronn.keycloak.provisioning;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.assertj.core.api.Assertions.tuple;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import de.cronn.keycloak.provisioning.Change.Target;
import de.cronn.keycloak.provisioning.Change.Type;
import java.io.IOException;
import java.util.ArrayList;
import java.util.Base64;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.keycloak.OAuth2Constants;
import org.keycloak.admin.client.Keycloak;
import org.keycloak.admin.client.KeycloakBuilder;
import org.keycloak.admin.client.resource.RealmResource;
import org.keycloak.admin.client.resource.RoleMappingResource;
import org.keycloak.representations.idm.ClientRepresentation;
import org.keycloak.representations.idm.CredentialRepresentation;
import org.keycloak.representations.idm.RoleRepresentation;
import org.keycloak.representations.idm.UserRepresentation;

class ClientRoleScopeProvisioningTest extends SharedKeycloakTest {

  private static final ManagedNaming NAMING = ManagedNaming.standard();

  private static final String APP = "system-app";
  private static final String API = "system-api";
  private static final String UNMANAGED = "unmanaged";
  private static final String USER = "system-alice";
  private static final String PASSWORD = "Str0ng-P4ssw0rd!";

  @BeforeEach
  void provisionClientsRolesAndUser() {
    withRealmManager(
        rm -> {
          rm.provisionManagedClients(List.of(loginClient(APP), loginClient(API)));
          rm.provisionManagedRoles(
              List.of(
                  RoleConfig.builder(role("Admin")).realmComposites(role("Employee")).build(),
                  RoleConfig.builder(role("Employee")).build(),
                  RoleConfig.builder(role("Auditor")).build()),
              Map.of(API, List.of(RoleConfig.builder(role("use")).build())));
          rm.provisionManagedUsers(List.of(user()));
        });
    ClientRepresentation unmanaged = new ClientRepresentation();
    unmanaged.setClientId(UNMANAGED);
    unmanaged.setFullScopeAllowed(false);
    realm().clients().create(unmanaged).close();
  }

  @Test
  void leavesARealmRoleOutOfTheTokenUntilTheClientIsScopedForIt() {
    assertThat(realmRolesInToken(APP)).isEmpty();
  }

  @Test
  void putsTheScopedRolesAndTheirCompositesIntoTheToken() {
    withRealmManager(
        rm ->
            rm.provisionManagedClientRoleScopes(
                List.of(
                    RoleScopeConfig.builder(APP)
                        .realmRoles(role("Admin"))
                        .clientRoles(API, role("use"))
                        .build())));

    assertThat(realmRolesInToken(APP)).containsExactlyInAnyOrder(role("Admin"), role("Employee"));
    assertThat(clientRolesInToken(APP, API)).containsExactly(role("use"));
  }

  @Test
  void reportsEveryWriteWithTheClient() {
    withRealmManager(
        rm ->
            assertThat(rm.provisionManagedClientRoleScopes(List.of(appScope())).changes())
                .extracting(Change::target, Change::name, Change::parent, Change::type)
                .containsExactly(
                    tuple(Target.SCOPE_REALM_ROLE, role("Admin"), APP, Type.ADDED),
                    tuple(Target.SCOPE_CLIENT_ROLE, API + ":" + role("use"), APP, Type.ADDED)));
  }

  @Test
  void sendsNoWritesWhenRerunUnchanged() {
    withRealmManager(rm -> rm.provisionManagedClientRoleScopes(List.of(appScope())));

    withRealmManager(
        rm -> assertChangesNothing(() -> rm.provisionManagedClientRoleScopes(List.of(appScope()))));
  }

  @Test
  void removesMappingsNoLongerDeclaredAndThoseOfUndeclaredClients() {
    withRealmManager(rm -> rm.provisionManagedClientRoleScopes(List.of(appScope())));
    scopeMappings(API).realmLevel().add(List.of(realmRole(role("Auditor"))));

    withRealmManager(
        rm ->
            assertThat(
                    rm.provisionManagedClientRoleScopes(
                            List.of(
                                RoleScopeConfig.builder(APP).realmRoles(role("Employee")).build()))
                        .changes())
                .extracting(Change::target, Change::name, Change::parent, Change::type)
                .containsExactlyInAnyOrder(
                    tuple(Target.SCOPE_REALM_ROLE, role("Admin"), APP, Type.REMOVED),
                    tuple(Target.SCOPE_CLIENT_ROLE, API + ":" + role("use"), APP, Type.REMOVED),
                    tuple(Target.SCOPE_REALM_ROLE, role("Employee"), APP, Type.ADDED),
                    tuple(Target.SCOPE_REALM_ROLE, role("Auditor"), API, Type.REMOVED)));

    withRealmManager(this::validateRoleScopeMappings);
  }

  @Test
  void neverTouchesAClientOutsideTheManagedNamespace() {
    scopeMappings(UNMANAGED).realmLevel().add(List.of(realmRole(role("Auditor"))));

    withRealmManager(
        rm -> assertChangesNothing(() -> rm.provisionManagedClientRoleScopes(List.of())));

    withRealmManager(this::validateRoleScopeMappings);
  }

  /** On-demand administration could delete the client, and its role with it. */
  @Test
  void rejectsARoleProvisioningDoesNotKeepBeforeTheFirstWrite() {
    RoleRepresentation read = new RoleRepresentation();
    read.setName("read");
    realm()
        .clients()
        .get(realm().clients().findByClientId(UNMANAGED).getFirst().getId())
        .roles()
        .create(read);
    RoleScopeConfig scope =
        RoleScopeConfig.builder(APP)
            .realmRoles(role("Admin"))
            .clientRoles(UNMANAGED, "read")
            .build();

    assertThatThrownBy(
            () -> withRealmManager(rm -> rm.provisionManagedClientRoleScopes(List.of(scope))))
        .isInstanceOf(KeycloakException.class)
        .hasMessageContaining(
            "The role scope of client '"
                + APP
                + "' declares role 'read' of client '"
                + UNMANAGED
                + "', which provisioning does not keep");

    assertThat(scopeMappings(APP).realmLevel().listAll()).isEmpty();
  }

  @Test
  void rejectsAnUnknownRoleBeforeTheFirstWrite() {
    RoleScopeConfig unknownRealmRole =
        RoleScopeConfig.builder(APP).realmRoles(role("Admin"), "no-such-role").build();
    RoleScopeConfig unknownClientRole =
        RoleScopeConfig.builder(APP).clientRoles(API, "no-such-role").build();

    assertThatThrownBy(
            () ->
                withRealmManager(
                    rm -> rm.provisionManagedClientRoleScopes(List.of(unknownRealmRole))))
        .isInstanceOf(KeycloakException.class)
        .hasMessageContaining("no-such-role")
        .hasMessageContaining(APP);
    assertThatThrownBy(
            () ->
                withRealmManager(
                    rm -> rm.provisionManagedClientRoleScopes(List.of(unknownClientRole))))
        .isInstanceOf(KeycloakException.class)
        .hasMessageContaining("no-such-role")
        .hasMessageContaining(API);

    assertThat(scopeMappings(APP).realmLevel().listAll()).isEmpty();
  }

  @Test
  void rejectsAClientThatIsUnknownOrUnmanaged() {
    for (String clientId : List.of(UNMANAGED, "system-nobody")) {
      assertThatThrownBy(
              () ->
                  withRealmManager(
                      rm ->
                          rm.provisionManagedClientRoleScopes(
                              List.of(
                                  RoleScopeConfig.builder(clientId)
                                      .realmRoles(role("Admin"))
                                      .build()))))
          .isInstanceOf(KeycloakException.class)
          .hasMessageContaining(clientId);
    }
  }

  @Test
  void rejectsAScopeForAClientWithFullScope() {
    ClientRepresentation fullScope = loginClient(APP);
    fullScope.setFullScopeAllowed(true);
    withRealmManager(rm -> rm.provisionManagedClients(List.of(fullScope, loginClient(API))));

    assertThatThrownBy(
            () -> withRealmManager(rm -> rm.provisionManagedClientRoleScopes(List.of(appScope()))))
        .isInstanceOf(KeycloakException.class)
        .hasMessageContaining("fullScopeAllowed");
  }

  @Test
  void rejectsAClientsOwnRoles() {
    RoleScopeConfig ownRoles = RoleScopeConfig.builder(API).clientRoles(API, role("use")).build();

    assertThatThrownBy(
            () -> withRealmManager(rm -> rm.provisionManagedClientRoleScopes(List.of(ownRoles))))
        .isInstanceOf(IllegalArgumentException.class)
        .hasMessageContaining("own roles");
  }

  private static RoleScopeConfig appScope() {
    return RoleScopeConfig.builder(APP)
        .realmRoles(role("Admin"))
        .clientRoles(API, role("use"))
        .build();
  }

  private static ClientRepresentation loginClient(String clientId) {
    ClientRepresentation client = new ClientRepresentation();
    client.setClientId(clientId);
    client.setPublicClient(true);
    client.setDirectAccessGrantsEnabled(true);
    return client;
  }

  /** The default user profile requires both names before a user can log in. */
  private static UserRepresentation user() {
    UserRepresentation user = new UserRepresentation();
    user.setUsername(USER);
    user.setEnabled(true);
    user.setEmail(USER + "@example.com");
    user.setFirstName("First");
    user.setLastName("Last");
    user.setRealmRoles(List.of(role("Admin")));
    user.setClientRoles(java.util.Map.of(API, List.of(role("use"))));
    CredentialRepresentation password = new CredentialRepresentation();
    password.setType(CredentialRepresentation.PASSWORD);
    password.setValue(PASSWORD);
    password.setTemporary(false);
    user.setCredentials(List.of(password));
    return user;
  }

  private static String role(String unprefixed) {
    return NAMING.roleName(unprefixed).value();
  }

  private RealmResource realm() {
    return adminClient().realm(REALM);
  }

  private RoleRepresentation realmRole(String name) {
    return realm().roles().get(name).toRepresentation();
  }

  private RoleMappingResource scopeMappings(String clientId) {
    return realm()
        .clients()
        .get(realm().clients().findByClientId(clientId).getFirst().getId())
        .getScopeMappings();
  }

  private List<String> realmRolesInToken(String clientId) {
    return names(accessToken(clientId).path("realm_access").path("roles"));
  }

  private List<String> clientRolesInToken(String clientId, String rolesOf) {
    return names(accessToken(clientId).path("resource_access").path(rolesOf).path("roles"));
  }

  private static List<String> names(JsonNode array) {
    List<String> names = new ArrayList<>();
    array.forEach(name -> names.add(name.asText()));
    return names;
  }

  private JsonNode accessToken(String clientId) {
    try (Keycloak keycloak =
        KeycloakBuilder.builder()
            .serverUrl(serverUrl())
            .realm(REALM)
            .grantType(OAuth2Constants.PASSWORD)
            .clientId(clientId)
            .username(USER)
            .password(PASSWORD)
            .build()) {
      String payload = keycloak.tokenManager().getAccessTokenString().split("\\.")[1];
      return new ObjectMapper().readTree(Base64.getUrlDecoder().decode(payload));
    } catch (IOException e) {
      throw new IllegalStateException(e);
    }
  }
}
