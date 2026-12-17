package com.sitepark.ies.security.core.usecase.totp;

import com.sitepark.ies.security.core.domain.service.AccessControl;
import com.sitepark.ies.security.core.domain.service.AuthenticationPolicyService;
import com.sitepark.ies.security.core.domain.service.SecurityChangeReporter;
import com.sitepark.ies.security.core.domain.value.AuthFactorType;
import com.sitepark.ies.security.core.domain.value.SecurityChangeType;
import com.sitepark.ies.security.core.domain.value.VaultEntryNames;
import com.sitepark.ies.security.core.port.TotpProvider;
import com.sitepark.ies.security.core.port.Vault;
import com.sitepark.ies.security.core.port.VaultProvider;
import com.sitepark.ies.sharedkernel.email.EmailMessageThemeIdentifier;
import com.sitepark.ies.sharedkernel.security.AccessDeniedException;
import jakarta.inject.Inject;
import org.jspecify.annotations.Nullable;

/**
 * Activates the TOTP secret that {@link GenerateTotpUrlUseCase} created, once the user has entered
 * a valid code of it. Until then a former secret stays in use, so an aborted setup does not lock
 * the user out.
 */
public class ConfirmTotpSecretUseCase {

  private final TotpProvider totpProvider;
  private final VaultProvider vaultProvider;
  private final AccessControl accessControl;

  private final AuthenticationPolicyService policyService;
  private final SecurityChangeReporter changeReporter;

  @Inject
  protected ConfirmTotpSecretUseCase(
      TotpProvider totpProvider,
      VaultProvider vaultProvider,
      AccessControl accessControl,
      AuthenticationPolicyService policyService,
      SecurityChangeReporter changeReporter) {
    this.policyService = policyService;
    this.changeReporter = changeReporter;
    this.totpProvider = totpProvider;
    this.vaultProvider = vaultProvider;
    this.accessControl = accessControl;
  }

  /**
   * As {@link #confirmTotpSecret(String, int, EmailMessageThemeIdentifier)}, the e-mail that tells
   * the user about the change in the default theme of its category.
   */
  public ConfirmTotpSecretResult confirmTotpSecret(String userId, int totpCode) {
    return this.confirmTotpSecret(userId, totpCode, null);
  }

  /**
   * Activates the pending secret if the code is valid.
   *
   * @throws com.sitepark.ies.security.core.domain.exception.AuthFactorNotAllowedException if TOTP
   *     is switched off
   * @throws AccessDeniedException if the caller may not manage the TOTP of the user
   */
  public ConfirmTotpSecretResult confirmTotpSecret(
      String userId, int totpCode, @Nullable EmailMessageThemeIdentifier theme) {
    this.policyService.requireFactorAllowed(AuthFactorType.TOTP);
    if (!this.accessControl.isGenerateTotpUrlAllowed(userId)) {
      throw new AccessDeniedException(
          "Confirming a TOTP secret is not allowed for user: " + userId);
    }
    Vault vault = this.vaultProvider.getUserVault(userId);
    if (!vault.hasSecret(VaultEntryNames.TOTP_SECRET_PENDING)) {
      return new ConfirmTotpSecretResult.NoPendingSecret();
    }
    String secret = vault.loadSecret(VaultEntryNames.TOTP_SECRET_PENDING);
    if (!this.totpProvider.validateTotpCode(secret, totpCode)) {
      return new ConfirmTotpSecretResult.InvalidCode();
    }
    vault.storeSecret(VaultEntryNames.TOTP_SECRET, secret);
    vault.deleteSecret(VaultEntryNames.TOTP_SECRET_PENDING);
    // a user has one code factor: the TOTP app replaces the e-mail code
    vault.deleteSecret(VaultEntryNames.EMAIL_CODE_ADDRESS);
    this.changeReporter.report(SecurityChangeType.TOTP_SET_UP, userId, null, theme);
    return new ConfirmTotpSecretResult.Confirmed();
  }
}
