package com.sitepark.ies.security.core.usecase.webauthn;

import com.sitepark.ies.security.core.domain.exception.InvalidPasskeyNameException;
import com.sitepark.ies.security.core.domain.service.AccessControl;
import com.sitepark.ies.security.core.port.WebAuthnProvider;
import com.sitepark.ies.sharedkernel.security.AccessDeniedException;
import jakarta.inject.Inject;
import org.jspecify.annotations.Nullable;

public class RenameWebAuthnRegisteredCredentialUseCase {

  /** The longest name a passkey can have. */
  public static final int MAX_NAME_LENGTH = 255;

  private final AccessControl accessControl;
  private final WebAuthnProvider webAuthnProvider;

  @Inject
  protected RenameWebAuthnRegisteredCredentialUseCase(
      AccessControl accessControl, WebAuthnProvider webAuthnProvider) {
    this.accessControl = accessControl;
    this.webAuthnProvider = webAuthnProvider;
  }

  /**
   * Sets the name of a passkey. The name is trimmed; a blank name removes it.
   *
   * @throws AccessDeniedException if the passkey belongs to another user and the caller has no full
   *     access
   * @throws InvalidPasskeyNameException if the name is longer than {@link #MAX_NAME_LENGTH}
   */
  public void renameWebAuthnRegisteredCredential(String id, @Nullable String name) {

    if (!this.accessControl.isWebAuthnRenameRegisteredCredentialAllowed(id)) {
      throw new AccessDeniedException(
          "Rename webAuthn registration credentials with id " + id + " not allowed");
    }

    String normalized = normalize(name);
    if (normalized != null && normalized.length() > MAX_NAME_LENGTH) {
      throw new InvalidPasskeyNameException(
          "The name of a passkey has at most " + MAX_NAME_LENGTH + " characters");
    }

    this.webAuthnProvider.renameRegisteredCredential(id, normalized);
  }

  private static @Nullable String normalize(@Nullable String name) {
    if (name == null || name.isBlank()) {
      return null;
    }
    return name.trim();
  }
}
