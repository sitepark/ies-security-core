package com.sitepark.ies.security.core.usecase.webauthn;

import com.sitepark.ies.security.core.domain.entity.WebAuthnRegisteredCredential;
import com.sitepark.ies.security.core.domain.service.SecurityChangeReporter;
import com.sitepark.ies.security.core.domain.value.SecurityChangeType;
import com.sitepark.ies.security.core.domain.value.WebAuthnRegistrationFinishResult;
import com.sitepark.ies.security.core.port.WebAuthnProvider;
import com.sitepark.ies.sharedkernel.email.EmailMessageThemeIdentifier;
import jakarta.inject.Inject;
import org.jspecify.annotations.Nullable;

public class FinishWebAuthnRegistrationUseCase {

  private final WebAuthnProvider webAuthnProvider;
  private final SecurityChangeReporter changeReporter;

  @Inject
  protected FinishWebAuthnRegistrationUseCase(
      WebAuthnProvider webAuthnProvider, SecurityChangeReporter changeReporter) {
    this.webAuthnProvider = webAuthnProvider;
    this.changeReporter = changeReporter;
  }

  /**
   * As {@link #finishWebAuthnRegistration(String, EmailMessageThemeIdentifier)}, the e-mail that
   * tells the user about the change in the default theme of its category.
   */
  public WebAuthnRegisteredCredential finishWebAuthnRegistration(String publicKeyCredentialJson) {
    return this.finishWebAuthnRegistration(publicKeyCredentialJson, null);
  }

  /** Returns the registered passkey. */
  public WebAuthnRegisteredCredential finishWebAuthnRegistration(
      String publicKeyCredentialJson, @Nullable EmailMessageThemeIdentifier theme) {
    WebAuthnRegistrationFinishResult result =
        this.webAuthnProvider.finishRegistration(publicKeyCredentialJson);
    this.changeReporter.report(
        SecurityChangeType.PASSKEY_ADDED, result.userId(), result.credential().name(), theme);
    return result.credential();
  }
}
