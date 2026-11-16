package de.cronn.keycloak.provisioning;

import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.function.UnaryOperator;

/**
 * Immutable copies for the configuration records, with {@code null} taken as empty. Role names are
 * a set in Keycloak, so the records keep only the first of repeated ones.
 */
final class ConfigCollections {

  private ConfigCollections() {}

  static <T> List<T> copyOf(List<T> list) {
    return list == null ? List.of() : List.copyOf(list);
  }

  static <T> List<T> distinct(List<T> list) {
    return list == null ? List.of() : List.copyOf(new LinkedHashSet<>(list));
  }

  static <T> Map<String, List<T>> copyOf(Map<String, List<T>> map) {
    return copyOf(map, ConfigCollections::copyOf);
  }

  static <T> Map<String, List<T>> distinctValues(Map<String, List<T>> map) {
    return copyOf(map, ConfigCollections::distinct);
  }

  private static <T> Map<String, List<T>> copyOf(
      Map<String, List<T>> map, UnaryOperator<List<T>> copyValues) {
    if (map == null) {
      return Map.of();
    }
    Map<String, List<T>> copy = new LinkedHashMap<>();
    map.forEach((key, values) -> copy.put(key, copyValues.apply(values)));
    return Collections.unmodifiableMap(copy);
  }
}
