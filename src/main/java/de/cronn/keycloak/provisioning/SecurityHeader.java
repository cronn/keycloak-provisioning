package de.cronn.keycloak.provisioning;

import java.util.Collections;
import java.util.EnumMap;
import java.util.LinkedHashMap;
import java.util.Map;
import org.keycloak.representations.idm.RealmRepresentation;

/** Browser security headers of a realm, keyed by the names Keycloak uses. */
public enum SecurityHeader {
  /** The {@code Content-Security-Policy} header. */
  CONTENT_SECURITY_POLICY("contentSecurityPolicy"),
  /** The {@code Content-Security-Policy-Report-Only} header. */
  CONTENT_SECURITY_POLICY_REPORT_ONLY("contentSecurityPolicyReportOnly"),
  /** The {@code Referrer-Policy} header. */
  REFERRER_POLICY("referrerPolicy"),
  /** The {@code Strict-Transport-Security} header. */
  STRICT_TRANSPORT_SECURITY("strictTransportSecurity"),
  /** The {@code X-Content-Type-Options} header. */
  X_CONTENT_TYPE_OPTIONS("xContentTypeOptions"),
  /** The {@code X-Frame-Options} header. */
  X_FRAME_OPTIONS("xFrameOptions"),
  /** The {@code X-Robots-Tag} header. */
  X_ROBOTS_TAG("xRobotsTag"),
  ;

  /** The values applied to headers that are not declared. */
  public static final Map<SecurityHeader, String> DEFAULT_VALUES =
      Map.of(
          CONTENT_SECURITY_POLICY,
              "default-src 'self'; script-src 'self' 'unsafe-inline'; frame-src 'self'; frame-ancestors 'self'; object-src 'none'; base-uri 'self';",
          CONTENT_SECURITY_POLICY_REPORT_ONLY, "",
          REFERRER_POLICY, "no-referrer",
          STRICT_TRANSPORT_SECURITY, "max-age=31536000; includeSubDomains",
          X_CONTENT_TYPE_OPTIONS, "nosniff",
          X_FRAME_OPTIONS, "SAMEORIGIN",
          X_ROBOTS_TAG, "none");

  /**
   * Creates a constant.
   *
   * @param keycloakName the key Keycloak uses in the realm's browser security headers
   */
  SecurityHeader(String keycloakName) {
    this.keycloakName = keycloakName;
  }

  private final String keycloakName;

  /**
   * Every header gets a value, so one that is no longer declared returns to its default rather than
   * keeping whatever it was last set to.
   *
   * @param declared the declared headers, may be {@code null}
   * @return an unmodifiable map with a value for every header
   */
  public static Map<SecurityHeader, String> mergeOverDefaults(
      Map<SecurityHeader, String> declared) {
    Map<SecurityHeader, String> merged = new EnumMap<>(DEFAULT_VALUES);
    if (declared != null) {
      merged.putAll(declared);
    }
    return Collections.unmodifiableMap(merged);
  }

  /**
   * Writes {@code headers} into the representation, leaving any other header Keycloak set.
   *
   * @param realmRepresentation the representation to modify
   * @param headers the headers to write
   */
  public static void applyTo(
      RealmRepresentation realmRepresentation, Map<SecurityHeader, String> headers) {
    Map<String, String> current = realmRepresentation.getBrowserSecurityHeaders();
    Map<String, String> browserSecurityHeaders = current == null ? new LinkedHashMap<>() : current;

    // The realm diff reports what changed, so this does not log as well.
    headers.forEach((header, value) -> browserSecurityHeaders.put(header.getKeycloakName(), value));

    realmRepresentation.setBrowserSecurityHeaders(browserSecurityHeaders);
  }

  /**
   * Returns the key Keycloak uses in the realm's browser security headers.
   *
   * @return the Keycloak name
   */
  public String getKeycloakName() {
    return keycloakName;
  }
}
