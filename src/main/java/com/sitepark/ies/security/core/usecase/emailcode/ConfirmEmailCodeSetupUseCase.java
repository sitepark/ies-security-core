package com.sitepark.ies.security.core.usecase.emailcode;

import com.sitepark.ies.security.core.domain.service.AccessControl;
import com.sitepark.ies.security.core.domain.service.AuthenticationPolicyService;
import com.sitepark.ies.security.core.domain.service.SecurityChangeReporter;
import com.sitepark.ies.security.core.domain.value.AuthFactorType;
import com.sitepark.ies.security.core.domain.value.EmailCodeSetupPayload;
import com.sitepark.ies.security.core.domain.value.SecurityChangeType;
import com.sitepark.ies.security.core.domain.value.VaultEntryNames;
import com.sitepark.ies.security.core.port.Vault;
import com.sitepark.ies.security.core.port.VaultProvider;
import com.sitepark.ies.sharedkernel.email.EmailMessageThemeIdentifier;
import com.sitepark.ies.sharedkernel.security.AccessDeniedException;
import com.sitepark.ies.sharedkernel.security.CodeVerificationChallenge;
import com.sitepark.ies.sharedkernel.security.CodeVerificationFailedException;
import com.sitepark.ies.sharedkernel.security.CodeVerificationService;
import jakarta.inject.Inject;
import org.jspecify.annotations.Nullable;

/**
 * Activates the e-mail code as second factor of a user once the code of {@link
 * StartEmailCodeSetupUseCase} is entered. A user has one code factor: the TOTP secret is removed.
 */
public class ConfirmEmailCodeSetupUseCase {

  private final AccessControl accessControl;
  private final AuthenticationPolicyService policyService;
  private final CodeVerificationService codeVerificationService;
  private final VaultProvider vaultProvider;
  private final SecurityChangeReporter changeReporter;

  @Inject
  protected ConfirmEmailCodeSetupUseCase(
      AccessControl accessControl,
      AuthenticationPolicyService policyService,
      CodeVerificationService codeVerificationService,
      VaultProvider vaultProvider,
      SecurityChangeReporter changeReporter) {
    this.accessControl = accessControl;
    this.policyService = policyService;
    this.codeVerificationService = codeVerificationService;
    this.vaultProvider = vaultProvider;
    this.changeReporter = changeReporter;
  }

  /**
   * As {@link #confirmEmailCodeSetup(String, String, int, EmailMessageThemeIdentifier)}, the e-mail
   * that tells the user about the change in the default theme of its category.
   */
  public ConfirmEmailCodeSetupResult confirmEmailCodeSetup(
      String userId, String challengeId, int code) {
    return this.confirmEmailCodeSetup(userId, challengeId, code, null);
  }

  /**
   * Activates the e-mail code if the code is valid.
   *
   * @throws com.sitepark.ies.security.core.domain.exception.AuthFactorNotAllowedException if the
   *     e-mail code is switched off
   * @throws AccessDeniedException if the caller may not manage the e-mail code of the user
   */
  public ConfirmEmailCodeSetupResult confirmEmailCodeSetup(
      String userId, String challengeId, int code, @Nullable EmailMessageThemeIdentifier theme) {
    this.policyService.requireFactorAllowed(AuthFactorType.EMAIL_CODE);
    if (!this.accessControl.isEmailCodeManageable(userId)) {
      throw new AccessDeniedException(
          "Confirming the e-mail code is not allowed for user: " + userId);
    }
    CodeVerificationChallenge challenge;
    try {
      challenge = this.codeVerificationService.finishChallenge(challengeId, code);
    } catch (CodeVerificationFailedException e) {
      return new ConfirmEmailCodeSetupResult.CodeRejected(e.getReason());
    }
    if (!(challenge.payload() instanceof EmailCodeSetupPayload(String payloadUser, String address))
        || !payloadUser.equals(userId)) {
      // a challenge of another user must not tell that it exists
      return new ConfirmEmailCodeSetupResult.CodeRejected(
          CodeVerificationFailedException.Reason.NOT_FOUND);
    }
    Vault vault = this.vaultProvider.getUserVault(userId);
    vault.storeSecret(VaultEntryNames.EMAIL_CODE_ADDRESS, address);
    vault.deleteSecret(VaultEntryNames.TOTP_SECRET);
    vault.deleteSecret(VaultEntryNames.TOTP_SECRET_PENDING);
    this.changeReporter.report(SecurityChangeType.EMAIL_CODE_SET_UP, userId, null, theme);
    return new ConfirmEmailCodeSetupResult.Confirmed();
  }
}
