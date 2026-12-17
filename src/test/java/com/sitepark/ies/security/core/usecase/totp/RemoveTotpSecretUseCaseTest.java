package com.sitepark.ies.security.core.usecase.totp;

import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.mockito.Mockito.any;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;

import com.sitepark.ies.security.core.domain.service.AccessControl;
import com.sitepark.ies.security.core.domain.service.SecurityChangeReporter;
import com.sitepark.ies.security.core.domain.value.SecurityChangeType;
import com.sitepark.ies.security.core.domain.value.VaultEntryNames;
import com.sitepark.ies.security.core.port.Vault;
import com.sitepark.ies.security.core.port.VaultProvider;
import com.sitepark.ies.sharedkernel.security.AccessDeniedException;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

class RemoveTotpSecretUseCaseTest {

  private VaultProvider vaultProvider;
  private AccessControl accessControl;
  private SecurityChangeReporter changeReporter;

  private RemoveTotpSecretUseCase useCase;

  @BeforeEach
  void setUp() {
    this.vaultProvider = mock();
    this.accessControl = mock();
    this.changeReporter = mock();

    this.useCase = new RemoveTotpSecretUseCase(vaultProvider, accessControl, changeReporter);
  }

  @Test
  void testAccessControl() {
    when(accessControl.isGenerateTotpUrlAllowed(any())).thenReturn(false);
    assertThrows(
        AccessDeniedException.class,
        () -> useCase.removeTotpSecret("userId"),
        "Expected AccessDeniedException to be thrown");
  }

  @Test
  @SuppressWarnings("PMD.UnitTestContainsTooManyAsserts")
  void removeTotpSecretSuccess() {
    String userId = "userId";
    when(accessControl.isGenerateTotpUrlAllowed(userId)).thenReturn(true);

    Vault vault = mock();
    when(vaultProvider.getUserVault(any())).thenReturn(vault);
    when(vault.hasSecret(VaultEntryNames.TOTP_SECRET)).thenReturn(true);

    useCase.removeTotpSecret(userId);

    verify(vault).deleteSecret(VaultEntryNames.TOTP_SECRET);
    verify(vault).deleteSecret(VaultEntryNames.TOTP_SECRET_PENDING);
    verify(changeReporter).report(SecurityChangeType.TOTP_REMOVED, userId, null, null);
  }

  @Test
  void removeAbortedSetupReportsNothing() {
    String userId = "userId";
    when(accessControl.isGenerateTotpUrlAllowed(userId)).thenReturn(true);
    Vault vault = mock();
    when(vaultProvider.getUserVault(any())).thenReturn(vault);

    useCase.removeTotpSecret(userId);

    verifyNoInteractions(changeReporter);
  }
}
