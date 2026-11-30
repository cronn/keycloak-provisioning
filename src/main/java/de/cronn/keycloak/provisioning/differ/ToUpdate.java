package de.cronn.keycloak.provisioning.differ;

/**
 * A pending update of an existing object.
 *
 * @param <T> the type of the object
 * @param newState the state to write
 * @param multiLineDiff a human-readable diff between the current and the new state
 */
public record ToUpdate<T>(T newState, String multiLineDiff) {}
