package com.sitepark.ies.security.core.usecase.webauthn;

import com.sitepark.ies.security.core.domain.value.PasskeyProvider;
import com.sitepark.ies.security.core.port.PasskeyProviderDirectory;
import jakarta.inject.Inject;
import java.util.Optional;
import java.util.UUID;
import org.jspecify.annotations.Nullable;

/**
 * Returns who created a passkey, e.g. the password manager or the security key, so that clients
 * can show its name and icon. The data is public, so no permission is checked.
 */
public class GetPasskeyProviderUseCase {

  private static final UUID ZERO_AAGUID = new UUID(0, 0);

  private final PasskeyProviderDirectory directory;

  @Inject
  protected GetPasskeyProviderUseCase(PasskeyProviderDirectory directory) {
    this.directory = directory;
  }

  /**
   * Finds the provider of a passkey.
   *
   * @param aaguid the AAGUID of the passkey as UUID string; {@code null} if it is unknown
   * @return the provider; empty if the AAGUID is missing, malformed or only zeros, as some
   *     authenticators send, or if the provider is unknown
   */
  public Optional<PasskeyProvider> getPasskeyProvider(@Nullable String aaguid) {
    if (aaguid == null || aaguid.isBlank()) {
      return Optional.empty();
    }
    UUID uuid;
    try {
      uuid = UUID.fromString(aaguid.trim());
    } catch (IllegalArgumentException e) {
      return Optional.empty();
    }
    if (ZERO_AAGUID.equals(uuid)) {
      return Optional.empty();
    }
    return this.directory.findByAaguid(uuid);
  }
}
