package de.cronn.keycloak.provisioning;

import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.MapperFeature;
import com.fasterxml.jackson.databind.SerializationFeature;
import com.fasterxml.jackson.databind.json.JsonMapper;
import de.cronn.assertions.validationfile.junit5.JUnit5ValidationFileAssertions;
import de.cronn.assertions.validationfile.normalization.ValidationNormalizer;
import java.util.Arrays;
import java.util.Comparator;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;
import java.util.TreeMap;
import java.util.function.Function;
import java.util.function.Predicate;
import java.util.stream.Collectors;
import org.keycloak.admin.client.resource.ClientResource;
import org.keycloak.admin.client.resource.IdentityProvidersResource;
import org.keycloak.representations.idm.AuthenticationExecutionInfoRepresentation;
import org.keycloak.representations.idm.AuthenticationFlowRepresentation;
import org.keycloak.representations.idm.ClientRepresentation;
import org.keycloak.representations.idm.ClientScopeRepresentation;
import org.keycloak.representations.idm.GroupRepresentation;
import org.keycloak.representations.idm.IdentityProviderMapperRepresentation;
import org.keycloak.representations.idm.IdentityProviderRepresentation;
import org.keycloak.representations.idm.MappingsRepresentation;
import org.keycloak.representations.idm.ProtocolMapperRepresentation;
import org.keycloak.representations.idm.RealmRepresentation;
import org.keycloak.representations.idm.RequiredActionProviderRepresentation;
import org.keycloak.representations.idm.RoleRepresentation;
import org.keycloak.representations.idm.UserProfileAttributeMetadata;
import org.keycloak.representations.idm.UserProfileMetadata;
import org.keycloak.representations.idm.UserRepresentation;
import org.keycloak.representations.userprofile.config.UPAttribute;
import org.keycloak.representations.userprofile.config.UPConfig;

public interface KeycloakTestTraits extends JUnit5ValidationFileAssertions {

  // Alphabetic property order is Jackson 3's default; configuring it keeps the validation files
  // stable across the move back to Jackson 3.
  JsonMapper DEFAULT_JSON_MAPPER =
      JsonMapper.builder().enable(MapperFeature.SORT_PROPERTIES_ALPHABETICALLY).build();

  ValidationNormalizer idReplacer = KeycloakNormalizers.ids();
  ValidationNormalizer timestampReplacer = KeycloakNormalizers.timestamps();

  static void normalizeRealm(RealmRepresentation realm) {
    if (realm.getOtpSupportedApplications() != null) {
      realm.setOtpSupportedApplications(
          realm.getOtpSupportedApplications().stream().sorted().toList());
    }

    if (realm.getSmtpServer() != null) {
      realm.setSmtpServer(new TreeMap<>(realm.getSmtpServer()));
    }

    Map<String, String> attributes = realm.getAttributes();
    if (attributes != null) {
      // Remove inconsistent attributes, these are already configured on the realm itself and only
      // sometimes show up here too
      removeKeyIfValueIsZero(attributes, "clientOfflineSessionIdleTimeout");
      removeKeyIfValueIsZero(attributes, "clientOfflineSessionMaxLifespan");
      removeKeyIfValueIsZero(attributes, "clientSessionIdleTimeout");
      removeKeyIfValueIsZero(attributes, "clientSessionMaxLifespan");
      realm.setAttributes(new TreeMap<>(attributes));
    }
  }

  static List<IdentityProviderRepresentation> normalizeIdentityProvider(
      List<IdentityProviderRepresentation> providers) {
    return providers.stream()
        .sorted(Comparator.comparing(IdentityProviderRepresentation::getAlias))
        .peek(idp -> idp.setConfig(new TreeMap<>(idp.getConfig())))
        .toList();
  }

  static void removeKeyIfValueIsZero(Map<String, String> attributes, String key) {
    if (Objects.equals(attributes.get(key), "0")) {
      attributes.remove(key);
    }
  }

  static void normalizeClient(ClientRepresentation client) {
    if (client.getDefaultClientScopes() != null) {
      client.getDefaultClientScopes().sort(Comparator.naturalOrder());
    }
    if (client.getOptionalClientScopes() != null) {
      client.getOptionalClientScopes().sort(Comparator.naturalOrder());
    }
    if (client.getRedirectUris() != null) {
      client.getRedirectUris().sort(Comparator.naturalOrder());
    }
    if (client.getAttributes() != null) {
      client.setAttributes(new TreeMap<>(client.getAttributes()));
    }
    if (client.getProtocolMappers() != null) {
      client.getProtocolMappers().sort(Comparator.comparing(ProtocolMapperRepresentation::getName));
    }
  }

  static void sortProtocolMappers(ClientScopeRepresentation c) {
    if (c.getProtocolMappers() != null) {
      c.setProtocolMappers(
          c.getProtocolMappers().stream()
              .sorted(Comparator.comparing(ProtocolMapperRepresentation::getName))
              .peek(p -> p.setConfig(new TreeMap<>(p.getConfig())))
              .toList());
    }
  }

  static UserRepresentation normalizeUser(UserRepresentation user) {
    if (user.getAttributes() != null) {
      TreeMap<String, List<String>> attributes = new TreeMap<>(user.getAttributes());
      // "saml.persistent.name.id.for.*" attribute only exists after login via external IDP and
      // cannot be removed
      attributes.keySet().stream()
          .filter(strings -> strings.startsWith("saml.persistent.name.id.for."))
          .toList()
          .forEach(attributes::remove);
      user.setAttributes(attributes.isEmpty() ? null : attributes);
    }

    normalizeUserProfileMetadata(user);

    return user;
  }

  static void normalizeUserProfileMetadata(UserRepresentation user) {
    UserProfileMetadata userProfileMetadata = user.getUserProfileMetadata();
    if (userProfileMetadata != null) {
      List<UserProfileAttributeMetadata> attributes = userProfileMetadata.getAttributes();
      if (attributes != null) {
        attributes.stream()
            .map(UserProfileAttributeMetadata::getValidators)
            .forEach(KeycloakTestTraits::sortValidatorMaps);
      }
    }
  }

  static void sortValidatorMaps(Map<String, Map<String, Object>> validator) {
    for (Map.Entry<String, Map<String, Object>> entry : validator.entrySet()) {
      LinkedHashMap<String, Object> sortedPattern =
          entry.getValue().entrySet().stream()
              .sorted(Map.Entry.comparingByKey())
              .collect(
                  Collectors.toMap(
                      Map.Entry::getKey,
                      Map.Entry::getValue,
                      (oldValue, newValue) -> oldValue,
                      LinkedHashMap::new));
      entry.setValue(sortedPattern);
    }
  }

  static UserRepresentation enrichWithRealmRoles(
      UserRepresentation userRepresentation, RealmManager realmManager) {
    List<String> realmRoles =
        realmManager
            .getRealmResource()
            .users()
            .get(userRepresentation.getId())
            .roles()
            .realmLevel()
            .listAll()
            .stream()
            .map(RoleRepresentation::getName)
            .sorted()
            .toList();
    userRepresentation.setRealmRoles(realmRoles);
    return userRepresentation;
  }

  /** Sub-groups at every level, sorted, each with its realm and client role mappings. */
  static List<GroupRepresentation> withSubGroupsAndRoles(
      List<GroupRepresentation> groups, RealmManager realmManager) {
    return groups.stream()
        .peek(group -> enrichWithRoles(group, realmManager))
        // Differs on every run, and the path already names the parent.
        .peek(group -> group.setParentId(null))
        .peek(
            group ->
                group.setSubGroups(
                    // A group listing never fills subGroups.
                    Objects.requireNonNullElse(group.getSubGroupCount(), 0L) == 0
                        ? List.of()
                        : withSubGroupsAndRoles(
                            realmManager
                                .getGroupResource(group.getId())
                                .getSubGroups(0, Integer.MAX_VALUE, false),
                            realmManager)))
        .sorted(Comparator.comparing(GroupRepresentation::getName))
        .toList();
  }

  static void enrichWithRoles(GroupRepresentation group, RealmManager realmManager) {
    MappingsRepresentation mappings = realmManager.getGroupResource(group.getId()).roles().getAll();
    List<String> realmRoles = sortedNames(mappings.getRealmMappings());
    // Keycloak leaves the fields unset for groups without roles; keep that shape, since existing
    // validation files were written with it.
    group.setRealmRoles(realmRoles.isEmpty() ? null : realmRoles);
    Map<String, List<String>> clientRoles = new TreeMap<>();
    if (mappings.getClientMappings() != null) {
      mappings
          .getClientMappings()
          .forEach(
              (clientId, mapped) -> clientRoles.put(clientId, sortedNames(mapped.getMappings())));
    }
    group.setClientRoles(clientRoles.isEmpty() ? null : clientRoles);
  }

  private static List<String> sortedNames(List<RoleRepresentation> roles) {
    return roles == null
        ? List.of()
        : roles.stream().map(RoleRepresentation::getName).sorted().toList();
  }

  /** Direct client role mappings by client id, left unset when there are none. */
  static UserRepresentation enrichWithClientRoles(
      UserRepresentation userRepresentation, RealmManager realmManager) {
    MappingsRepresentation mappings =
        realmManager.getUserResource(userRepresentation.getId()).roles().getAll();
    Map<String, List<String>> clientRoles = new TreeMap<>();
    if (mappings.getClientMappings() != null) {
      mappings
          .getClientMappings()
          .forEach(
              (clientId, mapped) -> clientRoles.put(clientId, sortedNames(mapped.getMappings())));
    }
    userRepresentation.setClientRoles(clientRoles.isEmpty() ? null : clientRoles);
    return userRepresentation;
  }

  /** Realm and client composites, the latter by client id. */
  static void enrichWithComposites(
      RoleRepresentation role, RealmManager realmManager, Map<String, String> clientIdsByUuid) {
    // A brief listing leaves attributes unset; keep that shape for a role without any, since
    // existing validation files were written with it.
    if (role.getAttributes() != null && role.getAttributes().isEmpty()) {
      role.setAttributes(null);
    }
    if (!Boolean.TRUE.equals(role.isComposite())) {
      return;
    }
    Set<RoleRepresentation> composites =
        realmManager.getRealmResource().rolesById().getRoleComposites(role.getId());
    RoleRepresentation.Composites names = new RoleRepresentation.Composites();
    names.setRealm(
        new LinkedHashSet<>(
            sortedNames(
                composites.stream()
                    .filter(composite -> !Boolean.TRUE.equals(composite.getClientRole()))
                    .toList())));
    Map<String, List<String>> clientComposites =
        composites.stream()
            .filter(composite -> Boolean.TRUE.equals(composite.getClientRole()))
            .collect(
                Collectors.groupingBy(
                    composite -> clientIdsByUuid.get(composite.getContainerId()),
                    TreeMap::new,
                    Collectors.collectingAndThen(
                        Collectors.toList(), KeycloakTestTraits::sortedNames)));
    names.setClient(clientComposites.isEmpty() ? null : clientComposites);
    role.setComposites(names);
  }

  private static Map<String, String> clientIdsByUuid(RealmManager realmManager) {
    return realmManager.getRealmResource().clients().findAll().stream()
        .collect(Collectors.toMap(ClientRepresentation::getId, ClientRepresentation::getClientId));
  }

  private static List<RoleRepresentation> withComposites(
      List<RoleRepresentation> roles, RealmManager realmManager) {
    Map<String, String> clientIdsByUuid = clientIdsByUuid(realmManager);
    return roles.stream()
        .peek(role -> enrichWithComposites(role, realmManager, clientIdsByUuid))
        .sorted(Comparator.comparing(RoleRepresentation::getName))
        .toList();
  }

  /** Keyed by path, since sub-groups of different parents may share a name. */
  static Map<String, List<String>> getGroupMemberships(
      RealmManager realmManager, List<GroupRepresentation> sortedGroups) {
    Map<String, List<String>> memberships = new TreeMap<>();
    addGroupMemberships(realmManager, sortedGroups, memberships);
    return memberships;
  }

  private static void addGroupMemberships(
      RealmManager realmManager,
      List<GroupRepresentation> groups,
      Map<String, List<String>> memberships) {
    for (GroupRepresentation group : groups) {
      memberships.put(group.getPath(), getGroupMembers(realmManager).apply(group));
      addGroupMemberships(realmManager, group.getSubGroups(), memberships);
    }
  }

  static Function<GroupRepresentation, List<String>> getGroupMembers(RealmManager realmManager) {
    return groupRepresentation ->
        realmManager.getGroupResource(groupRepresentation.getId()).members().stream()
            .map(UserRepresentation::getUsername)
            .sorted()
            .toList();
  }

  /**
   * Applied to every snapshot these assertions write. Override to add a project's own normalizers,
   * keeping the Keycloak ones:
   *
   * <pre>{@code
   * @Override
   * public ValidationNormalizer keycloakValidationNormalizer() {
   *   return KeycloakTestTraits.super.keycloakValidationNormalizer().and(myOwn());
   * }
   * }</pre>
   *
   * Compose from {@link KeycloakNormalizers} directly to leave some of them out instead.
   */
  default ValidationNormalizer keycloakValidationNormalizer() {
    return KeycloakNormalizers.forKeycloak(keycloakUrl());
  }

  default void validateKeycloakConfiguration(RealmManager realmManager) {
    validateRequiredActions(realmManager);
    validateFlows(realmManager);

    validateUpdatableKeycloakConfiguration(realmManager);
  }

  default void validateUpdatableKeycloakConfiguration(RealmManager realmManager) {
    validateRealm(realmManager);
    validateRealmRoles(realmManager);
    validateClientRoles(realmManager);
    validateGroups(realmManager);
    validateUsers(realmManager);
    validateUserProfile(realmManager);
    validateClientScopes(realmManager);
    validateClients(realmManager);
    validateRoleScopeMappings(realmManager);
    validateServiceAccountUsers(realmManager);
    validateIdentityProviders(realmManager);
  }

  default void validateClientScopes(RealmManager realmManager) {
    List<ClientScopeRepresentation> clientScopes =
        realmManager.getRealmResource().clientScopes().findAll().stream()
            .sorted(Comparator.comparing(ClientScopeRepresentation::getName))
            .peek(KeycloakTestTraits::sortProtocolMappers)
            .toList();

    assertWithJsonFileWithSuffix(clientScopes, keycloakValidationNormalizer(), "clientScopes");
  }

  /** Leaves out the scopes Keycloak creates itself. */
  default void validateCustomClientScopes(RealmManager realmManager) {
    List<ClientScopeRepresentation> clientScopes =
        realmManager.getRealmResource().clientScopes().findAll().stream()
            .filter(scope -> !KeycloakProvidedClientScope.isKeycloakProvided(scope.getName()))
            .sorted(Comparator.comparing(ClientScopeRepresentation::getName))
            .peek(KeycloakTestTraits::sortProtocolMappers)
            .toList();

    assertWithJsonFileWithSuffix(clientScopes, keycloakValidationNormalizer(), "clientScopes");
  }

  default void validateUserProfile(RealmManager realmManager) {
    UPConfig configuration =
        realmManager.getRealmResource().users().userProfile().getConfiguration();
    configuration.getAttributes().sort(Comparator.comparing(UPAttribute::getName));
    for (UPAttribute attribute : configuration.getAttributes()) {
      if (attribute.getValidations() != null) {
        attribute.setValidations(new TreeMap<>(attribute.getValidations()));
        for (Map.Entry<String, Map<String, Object>> entry : attribute.getValidations().entrySet()) {
          entry.setValue(new TreeMap<>(entry.getValue()));
        }
      }
    }
    assertWithJsonFileWithSuffix(configuration, idReplacer, "userProfile");
  }

  default void validateRequiredActions(RealmManager realmManager) {
    List<RequiredActionProviderRepresentation> requiredActions =
        realmManager.getRealmResource().flows().getRequiredActions().stream()
            .sorted(Comparator.comparing(RequiredActionProviderRepresentation::getName))
            .toList();

    assertWithJsonFileWithSuffix(requiredActions, idReplacer, "requiredActions");
  }

  default void validateRealm(RealmManager realmManager) {
    RealmRepresentation realm = realmManager.getRealmResource().toRepresentation();
    normalizeRealm(realm);
    assertWithJsonFileWithSuffix(realm, keycloakValidationNormalizer(), "realm");
  }

  default void validateClients(RealmManager realmManager) {
    List<ClientRepresentation> clients =
        realmManager.getRealmResource().clients().findAll().stream()
            .peek(KeycloakTestTraits::normalizeClient)
            .sorted(Comparator.comparing(ClientRepresentation::getClientId))
            .toList();

    assertWithJsonFileWithSuffix(clients, keycloakValidationNormalizer(), "clients");
  }

  /**
   * Leaves out the clients Keycloak creates itself, including the {@code <realm>-realm} clients of
   * the master realm.
   */
  default void validateCustomClients(RealmManager realmManager) {
    List<ClientRepresentation> clients =
        realmManager.getRealmResource().clients().findAll().stream()
            .filter(client -> !isKeycloakProvided(client))
            .peek(KeycloakTestTraits::normalizeClient)
            .sorted(Comparator.comparing(ClientRepresentation::getClientId))
            .toList();

    assertWithJsonFileWithSuffix(clients, keycloakValidationNormalizer(), "clients");
  }

  private static boolean isKeycloakProvided(ClientRepresentation client) {
    return Arrays.stream(KeycloakProvidedClient.values())
            .anyMatch(builtIn -> builtIn.getClientId().equals(client.getClientId()))
        || (client.getAttributes() != null
            && "true".equals(client.getAttributes().get("realm_client")));
  }

  default void validateServiceAccountUsers(RealmManager realmManager) {
    List<UserRepresentation> serviceAccountUsers =
        realmManager.getRealmResource().clients().findAll().stream()
            .filter(ClientRepresentation::isServiceAccountsEnabled)
            .map(ClientRepresentation::getClientId)
            .map(realmManager::getClientByClientId)
            .map(Optional::orElseThrow)
            .map(ClientResource::getServiceAccountUser)
            .filter(Objects::nonNull)
            .map(userRepresentation -> enrichWithRealmRoles(userRepresentation, realmManager))
            .map(KeycloakTestTraits::normalizeUser)
            .sorted(Comparator.comparing(UserRepresentation::getUsername))
            .toList();

    assertWithJsonFileWithSuffix(
        serviceAccountUsers, keycloakValidationNormalizer(), "serviceAccountUsers");
  }

  default void validateFlows(RealmManager realmManager) {
    assertWithJsonFileWithSuffix(
        flowsWithExecutions(realmManager, flow -> true), idReplacer, "flows");
  }

  /**
   * Leaves out the flows Keycloak ships itself, worth some 18 kB of JSON before a project adds any
   * of its own.
   */
  default void validateCustomFlows(RealmManager realmManager) {
    assertWithJsonFileWithSuffix(
        flowsWithExecutions(realmManager, flow -> flow.isBuiltIn() != Boolean.TRUE),
        idReplacer,
        "flows");
  }

  private List<FlowWithExecutions> flowsWithExecutions(
      RealmManager realmManager, Predicate<AuthenticationFlowRepresentation> include) {
    return realmManager.getRealmResource().flows().getFlows().stream()
        .filter(include)
        .sorted(Comparator.comparing(AuthenticationFlowRepresentation::getAlias))
        .map(
            flow ->
                new FlowWithExecutions(
                    flow, realmManager.getRealmResource().flows().getExecutions(flow.getAlias())))
        .toList();
  }

  default void validateUsers(RealmManager realmManager) {
    List<UserRepresentation> sortedUser =
        realmManager.getUsers(Integer.MAX_VALUE).stream()
            .map(userRepresentation -> enrichWithRealmRoles(userRepresentation, realmManager))
            .map(userRepresentation -> enrichWithClientRoles(userRepresentation, realmManager))
            .map(KeycloakTestTraits::normalizeUser)
            .sorted(Comparator.comparing(UserRepresentation::getUsername))
            .toList();

    assertWithJsonFileWithSuffix(sortedUser, idReplacer.and(timestampReplacer), "users");
  }

  /** Realm roles with their attributes and composites. */
  default void validateRealmRoles(RealmManager realmManager) {
    assertWithJsonFileWithSuffix(
        withComposites(realmManager.getRealmResource().roles().list(false), realmManager),
        idReplacer,
        "realmRoles");
  }

  /**
   * The roles of every client but Keycloak's own, by client id. Clients without roles are left out.
   */
  default void validateClientRoles(RealmManager realmManager) {
    Map<String, List<RoleRepresentation>> rolesByClientId = new TreeMap<>();
    for (ClientRepresentation client : realmManager.getRealmResource().clients().findAll()) {
      if (isKeycloakProvided(client)) {
        continue;
      }
      List<RoleRepresentation> roles =
          realmManager.getRealmResource().clients().get(client.getId()).roles().list(false);
      if (!roles.isEmpty()) {
        rolesByClientId.put(client.getClientId(), withComposites(roles, realmManager));
      }
    }
    assertWithJsonFileWithSuffix(rolesByClientId, idReplacer, "clientRoles");
  }

  /**
   * The realm and client roles each client is scoped for, by client id. Clients without any are
   * left out.
   */
  default void validateRoleScopeMappings(RealmManager realmManager) {
    Map<String, RoleNames> scopesByClientId = new TreeMap<>();
    for (ClientRepresentation client : realmManager.getRealmResource().clients().findAll()) {
      MappingsRepresentation mappings =
          realmManager.getRealmResource().clients().get(client.getId()).getScopeMappings().getAll();
      Map<String, List<String>> clientRoles = new TreeMap<>();
      if (mappings.getClientMappings() != null) {
        mappings
            .getClientMappings()
            .forEach(
                (clientId, mapped) -> clientRoles.put(clientId, sortedNames(mapped.getMappings())));
      }
      RoleNames scope = new RoleNames(sortedNames(mappings.getRealmMappings()), clientRoles);
      if (!scope.realm().isEmpty() || !scope.client().isEmpty()) {
        scopesByClientId.put(client.getClientId(), scope);
      }
    }
    assertWithJsonFileWithSuffix(scopesByClientId, idReplacer, "roleScopeMappings");
  }

  default void validateGroups(RealmManager realmManager) {
    List<GroupRepresentation> sortedGroups =
        withSubGroupsAndRoles(
            realmManager.getGroupsResource().groups(null, 0, Integer.MAX_VALUE, false),
            realmManager);
    assertWithJsonFileWithSuffix(sortedGroups, idReplacer, "groups");

    Map<String, List<String>> groupMemberships = getGroupMemberships(realmManager, sortedGroups);
    assertWithJsonFileWithSuffix(groupMemberships, idReplacer, "groupMembers");
  }

  default void validateIdentityProviders(RealmManager realmManager) {
    IdentityProvidersResource resource = realmManager.getRealmResource().identityProviders();
    List<IdentityProviderRepresentation> providers = normalizeIdentityProvider(resource.findAll());

    assertWithJsonFileWithSuffix(providers, keycloakValidationNormalizer(), "identity_providers");
    for (IdentityProviderRepresentation provider : providers) {
      List<IdentityProviderMapperRepresentation> mappers =
          resource.get(provider.getAlias()).getMappers().stream()
              .sorted(
                  Comparator.comparing(
                          IdentityProviderMapperRepresentation::getIdentityProviderAlias)
                      .thenComparing(IdentityProviderMapperRepresentation::getName))
              .toList();
      assertWithJsonFileWithSuffix(
          mappers,
          keycloakValidationNormalizer(),
          "identity_provider_mappers_" + provider.getAlias());
    }
  }

  default JsonMapper jsonMapper() {
    return DEFAULT_JSON_MAPPER;
  }

  String keycloakUrl();

  /** Realm role names, and client role names by client id. */
  record RoleNames(List<String> realm, Map<String, List<String>> client) {}

  record FlowWithExecutions(
      AuthenticationFlowRepresentation flow,
      List<AuthenticationExecutionInfoRepresentation> executions) {}

  private void assertWithJsonFileWithSuffix(
      Object actual, ValidationNormalizer validationNormalizer, String suffix) {
    String actualAsJsonString = toJson(actual);
    assertWithJsonFileWithSuffix(actualAsJsonString, validationNormalizer, suffix);
  }

  private String toJson(Object actual) {
    try {
      return jsonMapper()
          .writerWithDefaultPrettyPrinter()
          .without(SerializationFeature.FAIL_ON_EMPTY_BEANS)
          .writeValueAsString(actual);
    } catch (JsonProcessingException e) {
      throw new RuntimeException(e);
    }
  }
}
