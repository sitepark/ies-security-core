package com.sitepark.ies.security.core.usecase.webauthn;

import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import com.sitepark.ies.security.core.domain.exception.InvalidPasskeyNameException;
import com.sitepark.ies.security.core.domain.service.AccessControl;
import com.sitepark.ies.security.core.port.WebAuthnProvider;
import com.sitepark.ies.sharedkernel.security.AccessDeniedException;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

class RenameWebAuthnRegisteredCredentialUseCaseTest {

  private AccessControl accessControl;
  private WebAuthnProvider webAuthnProvider;
  private RenameWebAuthnRegisteredCredentialUseCase useCase;

  @BeforeEach
  void setUp() {
    this.accessControl = mock();
    this.webAuthnProvider = mock();
    this.useCase = new RenameWebAuthnRegisteredCredentialUseCase(accessControl, webAuthnProvider);
    when(this.accessControl.isWebAuthnRenameRegisteredCredentialAllowed(any())).thenReturn(true);
  }

  @Test
  void testAccessDenied() {
    when(this.accessControl.isWebAuthnRenameRegisteredCredentialAllowed("5")).thenReturn(false);

    assertThrows(
        AccessDeniedException.class,
        () -> this.useCase.renameWebAuthnRegisteredCredential("5", "Key"),
        "a passkey of another user should not be renamed");
  }

  @Test
  void testRename() {
    this.useCase.renameWebAuthnRegisteredCredential("5", "  YubiKey 5C ");

    verify(this.webAuthnProvider).renameRegisteredCredential("5", "YubiKey 5C");
  }

  @Test
  void testBlankNameRemovesName() {
    this.useCase.renameWebAuthnRegisteredCredential("5", "   ");

    verify(this.webAuthnProvider).renameRegisteredCredential("5", null);
  }

  @Test
  void testNullNameRemovesName() {
    this.useCase.renameWebAuthnRegisteredCredential("5", null);

    verify(this.webAuthnProvider).renameRegisteredCredential("5", null);
  }

  @Test
  void testNameOfMaximumLength() {
    String name = "a".repeat(RenameWebAuthnRegisteredCredentialUseCase.MAX_NAME_LENGTH);

    this.useCase.renameWebAuthnRegisteredCredential("5", name);

    verify(this.webAuthnProvider).renameRegisteredCredential("5", name);
  }

  @Test
  void testTooLongName() {
    String name = "a".repeat(RenameWebAuthnRegisteredCredentialUseCase.MAX_NAME_LENGTH + 1);

    assertThrows(
        InvalidPasskeyNameException.class,
        () -> this.useCase.renameWebAuthnRegisteredCredential("5", name),
        "a name over the maximum length should be refused");
  }
}
