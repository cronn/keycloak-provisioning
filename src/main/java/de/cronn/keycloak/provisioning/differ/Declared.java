package de.cronn.keycloak.provisioning.differ;

import java.util.Comparator;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.function.Predicate;
import java.util.function.UnaryOperator;

/**
 * Resolves a declared value against the one Keycloak holds. An undeclared value means Keycloak's
 * default, so removing a declaration restores that default rather than keeping the last value.
 *
 * <p>Each method returns {@code current} when it is already equivalent to the desired value, so a
 * representation that needs no update serializes exactly as before. Keycloak ignores a {@code null}
 * on update, which is why a default has to be sent as an explicit value.
 */
public final class Declared {

  private Declared() {}

  /**
   * {@code null} on either side stands for {@code keycloakDefault}.
   *
   * @param <V> the value type
   * @param declared the declared value, may be null
   * @param current the current value, may be null
   * @param keycloakDefault the value Keycloak uses when unset
   * @return {@code current} if equivalent to the desired value, else the desired value
   */
  public static <V> V orDefault(V declared, V current, V keycloakDefault) {
    V desired = declared != null ? declared : keycloakDefault;
    V effectiveCurrent = current != null ? current : keycloakDefault;
    return Objects.equals(desired, effectiveCurrent) ? current : desired;
  }

  /**
   * Keycloak clears a string on update only when sent {@code ""}.
   *
   * @param declared the declared value, may be null
   * @param current the current value, may be null
   * @return {@code current} if equivalent to the desired value, else the desired value
   */
  public static String orUnset(String declared, String current) {
    return orDefault(declared, current, "");
  }

  /**
   * Keycloak stores these lists as sets and returns them in an order of its own.
   *
   * @param declared the declared list, may be null
   * @param current the current list, may be null
   * @param keycloakDefault the list Keycloak uses when unset
   * @return {@code current} if equivalent to the desired list, else the desired list
   */
  public static List<String> orDefaultIgnoringOrder(
      List<String> declared, List<String> current, List<String> keycloakDefault) {
    List<String> desired = declared != null ? declared : keycloakDefault;
    List<String> effectiveCurrent = current != null ? current : keycloakDefault;
    return Set.copyOf(desired).equals(Set.copyOf(effectiveCurrent)) ? current : desired;
  }

  /**
   * For the attributes of roles, groups and users. Keycloak stores an attribute's values unordered
   * and skips an update that only reorders them, so the order is ignored. {@code null} on either
   * side stands for {@code keycloakDefault}.
   *
   * @param declared the declared attributes, may be null
   * @param current the current attributes, may be null
   * @param keycloakDefault the attributes Keycloak uses when unset
   * @return {@code current} if equivalent to the desired attributes, else the desired attributes
   */
  public static Map<String, List<String>> attributesOrDefault(
      Map<String, List<String>> declared,
      Map<String, List<String>> current,
      Map<String, List<String>> keycloakDefault) {
    Map<String, List<String>> desired = declared != null ? declared : keycloakDefault;
    Map<String, List<String>> effectiveCurrent = current != null ? current : keycloakDefault;
    return withSortedValues(desired).equals(withSortedValues(effectiveCurrent)) ? current : desired;
  }

  private static Map<String, List<String>> withSortedValues(Map<String, List<String>> attributes) {
    Map<String, List<String>> sorted = new HashMap<>();
    attributes.forEach(
        (name, values) ->
            sorted.put(
                name,
                values == null
                    ? List.of()
                    : values.stream()
                        .sorted(Comparator.nullsFirst(Comparator.naturalOrder()))
                        .toList()));
    return sorted;
  }

  /**
   * For maps Keycloak merges into on update, where a key left out keeps its value: a key that is no
   * longer declared is sent with {@code resetValue} instead.
   *
   * @param keycloakOwned keys Keycloak maintains itself, which are never reset
   * @param declared the declared map, may be null
   * @param current the current map, may be null
   * @param keycloakDefaults the entries Keycloak uses when unset
   * @param resetValue computes the value that resets a key given its current value
   * @return the map to send
   */
  public static Map<String, String> mergedMap(
      Map<String, String> declared,
      Map<String, String> current,
      Map<String, String> keycloakDefaults,
      Predicate<String> keycloakOwned,
      UnaryOperator<String> resetValue) {
    Map<String, String> currentOrEmpty = current != null ? current : Map.of();
    Map<String, String> desired = new LinkedHashMap<>(keycloakDefaults);
    if (declared != null) {
      desired.putAll(declared);
    }

    Map<String, String> result = new LinkedHashMap<>(currentOrEmpty);
    result.putAll(desired);
    for (String key : currentOrEmpty.keySet()) {
      if (!desired.containsKey(key) && !keycloakOwned.test(key)) {
        result.put(key, resetValue.apply(key));
      }
    }
    return result.equals(currentOrEmpty) ? current : result;
  }
}
