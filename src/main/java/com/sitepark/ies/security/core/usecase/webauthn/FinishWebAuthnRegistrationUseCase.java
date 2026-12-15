package com.sitepark.ies.security.core.usecase.webauthn;

import com.sitepark.ies.security.core.domain.entity.WebAuthnRegisteredCredential;
import com.sitepark.ies.security.core.domain.service.SecurityChangeReporter;
import com.sitepark.ies.security.core.domain.value.SecurityChangeType;
import com.sitepark.ies.security.core.domain.value.WebAuthnRegistrationFinishResult;
import com.sitepark.ies.security.core.port.WebAuthnProvider;
import jakarta.inject.Inject;

public class FinishWebAuthnRegistrationUseCase {

  private final WebAuthnProvider webAuthnProvider;
  private final SecurityChangeReporter changeReporter;

  @Inject
  protected FinishWebAuthnRegistrationUseCase(
      WebAuthnProvider webAuthnProvider, SecurityChangeReporter changeReporter) {
    this.webAuthnProvider = webAuthnProvider;
    this.changeReporter = changeReporter;
  }

  /** Returns the registered passkey. */
  public WebAuthnRegisteredCredential finishWebAuthnRegistration(String publicKeyCredentialJson) {
    WebAuthnRegistrationFinishResult result =
        this.webAuthnProvider.finishRegistration(publicKeyCredentialJson);
    this.changeReporter.report(
        SecurityChangeType.PASSKEY_ADDED, result.userId(), result.credential().name());
    return result.credential();
  }
}
