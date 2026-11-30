package de.cronn.keycloak.provisioning.differ;

/**
 * Copies the declared properties of one representation onto another.
 *
 * @param <T> the representation type
 */
public interface PropertyUpdater<T> {
  /**
   * Copies the properties from {@code source} onto {@code target}.
   *
   * @param target the representation to modify
   * @param source the representation holding the declared values
   */
  void update(T target, T source);
}
