package de.cronn.keycloak.provisioning;

import java.io.Serial;

/** Thrown when an interaction with Keycloak fails or a provisioning precondition is violated. */
public class KeycloakException extends RuntimeException {
  @Serial private static final long serialVersionUID = 0;

  /**
   * Creates an exception with a cause.
   *
   * @param message the detail message
   * @param cause the underlying cause
   */
  public KeycloakException(String message, Throwable cause) {
    super(message, cause);
  }

  /**
   * Creates an exception without a cause.
   *
   * @param message the detail message
   */
  public KeycloakException(String message) {
    super(message);
  }
}
