package de.cronn.keycloak.provisioning;

import java.util.ArrayList;
import java.util.List;

/**
 * What a provisioning call changed. Holds only the writes this library reports, so the empty result
 * of an unchanged rerun is the common case. The provisioning client's bootstrap on connect is not
 * included.
 *
 * @param changes the reported changes, in the order they were made
 */
public record ProvisioningResult(List<Change> changes) {

  /** Takes an immutable copy of the changes. */
  public ProvisioningResult {
    changes = List.copyOf(changes);
  }

  /**
   * Returns a result without any change.
   *
   * @return an empty result
   */
  public static ProvisioningResult none() {
    return new ProvisioningResult(List.of());
  }

  /**
   * Tells whether anything was changed.
   *
   * @return {@code true} if at least one change was made
   */
  public boolean hasChanges() {
    return !changes.isEmpty();
  }

  /**
   * Combines this result with another one.
   *
   * @param other the result whose changes are appended
   * @return a result with the changes of this result followed by those of {@code other}
   */
  public ProvisioningResult plus(ProvisioningResult other) {
    List<Change> combined = new ArrayList<>(changes);
    combined.addAll(other.changes);
    return new ProvisioningResult(combined);
  }
}
