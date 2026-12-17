package com.sitepark.ies.security.core.port;

import com.sitepark.ies.security.core.domain.value.PasskeyProvider;
import java.util.Optional;
import java.util.UUID;

/** Looks up who created a passkey by the AAGUID of its authenticator. */
@FunctionalInterface
public interface PasskeyProviderDirectory {

  /**
   * Finds the provider of an authenticator.
   *
   * @param aaguid the AAGUID the authenticator sent at registration
   * @return the provider; empty if it is unknown or the directory has no data yet
   */
  Optional<PasskeyProvider> findByAaguid(UUID aaguid);
}
