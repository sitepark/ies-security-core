package com.sitepark.ies.security.core.usecase.webauthn;

import static org.junit.jupiter.api.Assertions.assertSame;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import com.sitepark.ies.security.core.domain.entity.WebAuthnRegisteredCredential;
import com.sitepark.ies.security.core.domain.service.SecurityChangeReporter;
import com.sitepark.ies.security.core.domain.value.SecurityChangeType;
import com.sitepark.ies.security.core.domain.value.WebAuthnRegistrationFinishResult;
import com.sitepark.ies.security.core.port.WebAuthnProvider;
import com.sitepark.ies.sharedkernel.email.EmailMessageThemeIdentifier;
import java.time.Instant;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

class FinishWebAuthnRegistrationUseCaseTest {

  private WebAuthnProvider webAuthnProvider;
  private SecurityChangeReporter changeReporter;
  private FinishWebAuthnRegistrationUseCase useCase;

  @BeforeEach
  void setUp() {
    this.webAuthnProvider = mock();
    this.changeReporter = mock();
    this.useCase =
        new FinishWebAuthnRegistrationUseCase(this.webAuthnProvider, this.changeReporter);
  }

  private WebAuthnRegisteredCredential credential() {
    return new WebAuthnRegisteredCredential(
        "7", "Laptop", Instant.parse("2026-12-15T10:00:00Z"), null, null, null, true);
  }

  @Test
  void testFinishWebAuthnRegistration() {
    WebAuthnRegisteredCredential credential = credential();
    when(this.webAuthnProvider.finishRegistration("key"))
        .thenReturn(new WebAuthnRegistrationFinishResult("5", credential));

    assertSame(
        credential,
        this.useCase.finishWebAuthnRegistration("key"),
        "the registered passkey should be returned");
  }

  @Test
  void testReportsAddedPasskey() {
    when(this.webAuthnProvider.finishRegistration("key"))
        .thenReturn(new WebAuthnRegistrationFinishResult("5", credential()));

    this.useCase.finishWebAuthnRegistration("key");

    verify(this.changeReporter).report(SecurityChangeType.PASSKEY_ADDED, "5", "Laptop", null);
  }

  @Test
  void testPassesThemeToReport() {
    when(this.webAuthnProvider.finishRegistration("key"))
        .thenReturn(new WebAuthnRegistrationFinishResult("5", credential()));
    EmailMessageThemeIdentifier theme = EmailMessageThemeIdentifier.of("notification", "infosite6");

    this.useCase.finishWebAuthnRegistration("key", theme);

    verify(this.changeReporter).report(SecurityChangeType.PASSKEY_ADDED, "5", "Laptop", theme);
  }
}
