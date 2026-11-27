package de.cronn.keycloak.provisioning;

import static org.assertj.core.api.Assertions.assertThat;

import jakarta.ws.rs.core.Response;
import java.util.HashSet;
import java.util.List;
import java.util.Set;
import java.util.function.Consumer;
import org.junit.jupiter.api.Test;
import org.keycloak.admin.client.resource.RealmResource;
import org.keycloak.representations.idm.ClientRepresentation;
import org.keycloak.representations.idm.RoleRepresentation;

/**
 * Pins the roles Keycloak creates itself, so that upgrading the Keycloak image fails here when one
 * of them is gone or a new one is not recognized. An unrecognized one could not be referred to by
 * provisioning and would be left to on-demand administration to rename or delete.
 */
class KeycloakProvidedRolesTest extends SharedKeycloakTest {

  private static final String MASTER = "master";

  @Test
  void knowsExactlyTheRealmRolesOfAFreshRealm() {
    Set<String> expected = new HashSet<>(KeycloakProvidedRoles.REALM_ROLES);
    expected.add("default-roles-" + REALM);

    assertThat(realmRoleNames(REALM)).containsExactlyInAnyOrderElementsOf(expected);
    withRealmManager(REALM, this::assertEveryRealmRoleIsKeycloakProvided);
  }

  /** Other tests of the shared container leave master's roles alone, so they are still fresh. */
  @Test
  void knowsExactlyTheRealmRolesOfMaster() {
    Set<String> expected = new HashSet<>(KeycloakProvidedRoles.REALM_ROLES);
    expected.addAll(KeycloakProvidedRoles.MASTER_REALM_ROLES);
    expected.add("default-roles-" + MASTER);

    assertThat(realmRoleNames(MASTER)).containsExactlyInAnyOrderElementsOf(expected);
    withRealmManager(MASTER, this::assertEveryRealmRoleIsKeycloakProvided);
  }

  /**
   * Keycloak creates one admin client per realm in master, named {@code <realm>-realm}, with as
   * many roles as realm-management. Only the attribute tells it apart from a client created by
   * hand.
   */
  @Test
  void recognizesThePerRealmAdminClientsOfMasterByTheirAttribute() {
    for (String clientId : List.of(MASTER + "-realm", REALM + "-realm")) {
      ClientRepresentation client = client(MASTER, clientId);
      assertThat(client.getAttributes())
          .as(clientId)
          .containsEntry(KeycloakProvidedRoles.REALM_CLIENT_ATTRIBUTE, "true");
      assertThat(KeycloakProvidedRoles.isKeycloakProvided(client)).as(clientId).isTrue();
    }
  }

  @Test
  void knowsEveryClientRoleOfAFreshRealmAndOfMaster() {
    withRealmManager(REALM, this::assertEveryClientRoleIsKeycloakProvided);
    withRealmManager(MASTER, this::assertEveryClientRoleIsKeycloakProvided);
  }

  @Test
  void createsUmaProtectionForAClientWithAuthorizationServices() {
    ClientRepresentation billing = new ClientRepresentation();
    billing.setClientId("billing");
    billing.setPublicClient(false);
    billing.setServiceAccountsEnabled(true);
    billing.setAuthorizationServicesEnabled(true);
    try (Response response = realm(REALM).clients().create(billing)) {
      assertThat(response.getStatus()).isEqualTo(201);
    }

    ClientRepresentation client = client(REALM, "billing");
    assertThat(roleNames(realm(REALM).clients().get(client.getId()).roles().list()))
        .containsExactly(KeycloakProvidedRoles.UMA_PROTECTION);
    withRealmManager(
        REALM,
        realmManager ->
            assertThat(
                    new KeycloakProvidedRoles(realmManager)
                        .isKeycloakProvided(
                            RoleRef.client("billing", KeycloakProvidedRoles.UMA_PROTECTION),
                            client))
                .isTrue());
  }

  private void assertEveryRealmRoleIsKeycloakProvided(RealmManager realmManager) {
    KeycloakProvidedRoles keycloakProvidedRoles = new KeycloakProvidedRoles(realmManager);
    assertThat(realmRoleNames(realmManager.getRealmName()))
        .allMatch(name -> keycloakProvidedRoles.isKeycloakProvided(RoleRef.realm(name), null));
  }

  private void assertEveryClientRoleIsKeycloakProvided(RealmManager realmManager) {
    KeycloakProvidedRoles keycloakProvidedRoles = new KeycloakProvidedRoles(realmManager);
    RealmResource realm = realmManager.getRealmResource();
    for (ClientRepresentation client : realm.clients().findAll()) {
      List<String> names = roleNames(realm.clients().get(client.getId()).roles().list());
      assertThat(names)
          .as(
              "roles of client '%s' in realm '%s'",
              client.getClientId(), realmManager.getRealmName())
          .allMatch(
              name ->
                  keycloakProvidedRoles.isKeycloakProvided(
                      RoleRef.client(client.getClientId(), name), client));
    }
  }

  private void withRealmManager(String realm, Consumer<RealmManager> action) {
    try (var connectionManager = connectionManager()) {
      action.accept(connectionManager.realmManager(realm));
    }
  }

  private RealmResource realm(String realm) {
    return adminClient().realm(realm);
  }

  private ClientRepresentation client(String realm, String clientId) {
    return realm(realm).clients().findByClientId(clientId).getFirst();
  }

  private List<String> realmRoleNames(String realm) {
    return roleNames(realm(realm).roles().list());
  }

  private static List<String> roleNames(List<RoleRepresentation> roles) {
    return roles.stream().map(RoleRepresentation::getName).toList();
  }
}
