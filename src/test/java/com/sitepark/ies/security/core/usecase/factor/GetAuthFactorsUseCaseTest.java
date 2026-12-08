package com.sitepark.ies.security.core.usecase.factor;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

import com.sitepark.ies.security.core.domain.service.AccessControl;
import com.sitepark.ies.security.core.domain.value.AuthFactorType;
import com.sitepark.ies.security.core.domain.value.VaultEntryNames;
import com.sitepark.ies.security.core.port.Vault;
import com.sitepark.ies.security.core.port.VaultProvider;
import com.sitepark.ies.sharedkernel.security.AccessDeniedException;
import java.util.List;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

class GetAuthFactorsUseCaseTest {

  private AccessControl accessControl;
  private Vault vault;
  private GetAuthFactorsUseCase useCase;

  @BeforeEach
  void setUp() {
    this.accessControl = mock();
    this.vault = mock();
    VaultProvider vaultProvider = mock();
    when(vaultProvider.getUserVault("7")).thenReturn(this.vault);
    this.useCase = new GetAuthFactorsUseCase(this.accessControl, vaultProvider);
  }

  @Test
  void testAccessDenied() {
    assertThrows(
        AccessDeniedException.class,
        () -> this.useCase.getAuthFactors("7"),
        "reading another user's second factors must need access");
  }

  @Test
  void testNone() {
    when(this.accessControl.isGetAuthFactorsAllowed("7")).thenReturn(true);
    assertEquals(
        List.of(),
        this.useCase.getAuthFactors("7"),
        "a user without secrets must have no second factor");
  }

  @Test
  void testTotp() {
    when(this.accessControl.isGetAuthFactorsAllowed("7")).thenReturn(true);
    when(this.vault.hasSecret(VaultEntryNames.TOTP_SECRET)).thenReturn(true);
    assertEquals(
        List.of(AuthFactorType.TOTP),
        this.useCase.getAuthFactors("7"),
        "a confirmed TOTP secret must count as TOTP");
  }

  @Test
  void testPendingTotpDoesNotCount() {
    when(this.accessControl.isGetAuthFactorsAllowed("7")).thenReturn(true);
    when(this.vault.hasSecret(VaultEntryNames.TOTP_SECRET_PENDING)).thenReturn(true);
    assertEquals(
        List.of(), this.useCase.getAuthFactors("7"), "an unconfirmed TOTP secret must not count");
  }

  @Test
  void testEmailCode() {
    when(this.accessControl.isGetAuthFactorsAllowed("7")).thenReturn(true);
    when(this.vault.hasSecret(VaultEntryNames.EMAIL_CODE_ADDRESS)).thenReturn(true);
    assertEquals(
        List.of(AuthFactorType.EMAIL_CODE),
        this.useCase.getAuthFactors("7"),
        "a confirmed e-mail code address must count as EMAIL_CODE");
  }

  @Test
  void testBoth() {
    when(this.accessControl.isGetAuthFactorsAllowed("7")).thenReturn(true);
    when(this.vault.hasSecret(VaultEntryNames.TOTP_SECRET)).thenReturn(true);
    when(this.vault.hasSecret(VaultEntryNames.EMAIL_CODE_ADDRESS)).thenReturn(true);
    assertEquals(
        List.of(AuthFactorType.TOTP, AuthFactorType.EMAIL_CODE),
        this.useCase.getAuthFactors("7"),
        "both factors must be listed in enum order");
  }
}
