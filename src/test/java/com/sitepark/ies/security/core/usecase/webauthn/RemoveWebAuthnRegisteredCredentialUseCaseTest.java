package com.sitepark.ies.security.core.usecase.webauthn;

import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import com.sitepark.ies.security.core.domain.entity.WebAuthnRegisteredCredential;
import com.sitepark.ies.security.core.domain.service.AccessControl;
import com.sitepark.ies.security.core.domain.service.SecurityChangeReporter;
import com.sitepark.ies.security.core.domain.value.SecurityChangeType;
import com.sitepark.ies.security.core.port.WebAuthnProvider;
import com.sitepark.ies.sharedkernel.security.AccessDeniedException;
import java.time.Instant;
import java.util.List;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

class RemoveWebAuthnRegisteredCredentialUseCaseTest {
  private AccessControl accessControl;
  private WebAuthnProvider webAuthnProvider;
  private SecurityChangeReporter changeReporter;
  private RemoveWebAuthnRegisteredCredentialUseCase useCase;

  @BeforeEach
  void setUp() {
    this.accessControl = mock();
    this.webAuthnProvider = mock();
    this.changeReporter = mock();
    this.useCase =
        new RemoveWebAuthnRegisteredCredentialUseCase(
            accessControl, webAuthnProvider, changeReporter);
  }

  @Test
  void testAccessControl() {
    when(this.accessControl.isWebAuthnRemoveRegisteredCredentialsAllowed(any())).thenReturn(false);
    assertThrows(
        AccessDeniedException.class,
        () -> {
          useCase.removeWebAuthnRegisteredCredential("123");
        });
  }

  @Test
  void testRemoveWebAuthnRegisteredCredential() {
    when(this.accessControl.isWebAuthnRemoveRegisteredCredentialsAllowed(any())).thenReturn(true);

    String userId = "123";
    useCase.removeWebAuthnRegisteredCredential(userId);
    verify(this.webAuthnProvider).removeRegisteredCredential(userId);
  }

  @Test
  void testReportsRemovedPasskeyWithItsName() {
    when(this.accessControl.isWebAuthnRemoveRegisteredCredentialsAllowed(any())).thenReturn(true);
    when(this.webAuthnProvider.getUserIdById("c1")).thenReturn("7");
    when(this.webAuthnProvider.findRegisteredCredentialByUserId("7"))
        .thenReturn(
            List.of(
                new WebAuthnRegisteredCredential(
                    "c0", "Phone", Instant.EPOCH, null, null, null, null),
                new WebAuthnRegisteredCredential(
                    "c1", "Laptop", Instant.EPOCH, null, null, null, null)));

    useCase.removeWebAuthnRegisteredCredential("c1");

    verify(this.changeReporter).report(SecurityChangeType.PASSKEY_REMOVED, "7", "Laptop", null);
  }

  @Test
  void testReportsRemovedPasskeyWithoutName() {
    when(this.accessControl.isWebAuthnRemoveRegisteredCredentialsAllowed(any())).thenReturn(true);
    when(this.webAuthnProvider.getUserIdById("c1")).thenReturn("7");
    when(this.webAuthnProvider.findRegisteredCredentialByUserId("7"))
        .thenReturn(
            List.of(
                new WebAuthnRegisteredCredential(
                    "c1", null, Instant.EPOCH, null, null, null, null)));

    useCase.removeWebAuthnRegisteredCredential("c1");

    verify(this.changeReporter).report(SecurityChangeType.PASSKEY_REMOVED, "7", null, null);
  }
}
