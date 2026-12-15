package com.sitepark.ies.security.core.usecase.webauthn;

import com.sitepark.ies.security.core.domain.entity.WebAuthnRegisteredCredential;
import com.sitepark.ies.security.core.domain.service.AccessControl;
import com.sitepark.ies.security.core.domain.service.SecurityChangeReporter;
import com.sitepark.ies.security.core.domain.value.SecurityChangeType;
import com.sitepark.ies.security.core.port.WebAuthnProvider;
import com.sitepark.ies.sharedkernel.security.AccessDeniedException;
import jakarta.inject.Inject;
import org.jspecify.annotations.Nullable;

public class RemoveWebAuthnRegisteredCredentialUseCase {

  private final AccessControl accessControl;
  private final WebAuthnProvider webAuthnProvider;
  private final SecurityChangeReporter changeReporter;

  @Inject
  protected RemoveWebAuthnRegisteredCredentialUseCase(
      AccessControl accessControl,
      WebAuthnProvider webAuthnProvider,
      SecurityChangeReporter changeReporter) {
    this.accessControl = accessControl;
    this.webAuthnProvider = webAuthnProvider;
    this.changeReporter = changeReporter;
  }

  public void removeWebAuthnRegisteredCredential(String id) {

    if (!this.accessControl.isWebAuthnRemoveRegisteredCredentialsAllowed(id)) {
      throw new AccessDeniedException(
          "Remove webAuthn registration credentials with id " + id + " not allowed");
    }

    String userId = this.webAuthnProvider.getUserIdById(id);
    String passkeyName = this.passkeyName(userId, id);

    this.webAuthnProvider.removeRegisteredCredential(id);

    this.changeReporter.report(SecurityChangeType.PASSKEY_REMOVED, userId, passkeyName);
  }

  private @Nullable String passkeyName(String userId, String id) {
    return this.webAuthnProvider.findRegisteredCredentialByUserId(userId).stream()
        .filter(credential -> credential.id().equals(id))
        .map(WebAuthnRegisteredCredential::name)
        .findFirst()
        .orElse(null);
  }
}
