package com.sitepark.ies.security.core.usecase.webauthn;

import static org.junit.jupiter.api.Assertions.assertSame;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

import com.sitepark.ies.security.core.domain.entity.WebAuthnRegisteredCredential;
import com.sitepark.ies.security.core.port.WebAuthnProvider;
import java.time.Instant;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

class FinishWebAuthnRegistrationUseCaseTest {

  private WebAuthnProvider webAuthnProvider;

  private FinishWebAuthnRegistrationUseCase useCase;

  @BeforeEach
  void setUp() {
    this.webAuthnProvider = mock();

    this.useCase = new FinishWebAuthnRegistrationUseCase(webAuthnProvider);
  }

  @Test
  void testFinishWebAuthnRegistration() {
    WebAuthnRegisteredCredential credential =
        new WebAuthnRegisteredCredential(
            "7", null, Instant.parse("2026-12-15T10:00:00Z"), null, null, null, true);
    when(this.webAuthnProvider.finishRegistration("key")).thenReturn(credential);

    assertSame(
        credential,
        this.useCase.finishWebAuthnRegistration("key"),
        "the registered passkey should be returned");
  }
}
