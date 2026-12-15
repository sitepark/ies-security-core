package com.sitepark.ies.security.core.usecase.webauthn;

import com.sitepark.ies.security.core.domain.entity.WebAuthnRegisteredCredential;
import com.sitepark.ies.security.core.port.WebAuthnProvider;
import jakarta.inject.Inject;

public class FinishWebAuthnRegistrationUseCase {

  private final WebAuthnProvider webAuthnProvider;

  @Inject
  protected FinishWebAuthnRegistrationUseCase(WebAuthnProvider webAuthnProvider) {
    this.webAuthnProvider = webAuthnProvider;
  }

  /** Returns the registered passkey. */
  public WebAuthnRegisteredCredential finishWebAuthnRegistration(String publicKeyCredentialJson) {
    return this.webAuthnProvider.finishRegistration(publicKeyCredentialJson);
  }
}
