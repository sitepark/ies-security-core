package com.sitepark.ies.security.core.usecase.emailcode;

import com.sitepark.ies.security.core.domain.service.AccessControl;
import com.sitepark.ies.security.core.domain.service.AuthenticationPolicyService;
import com.sitepark.ies.security.core.port.EmailCodeSender;
import com.sitepark.ies.security.core.port.UserService;
import com.sitepark.ies.sharedkernel.email.EmailMessageThemeIdentifier;
import com.sitepark.ies.sharedkernel.security.CodeVerificationFailedException;
import com.sitepark.ies.sharedkernel.security.CodeVerificationResend;
import com.sitepark.ies.sharedkernel.security.CodeVerificationService;
import jakarta.inject.Inject;
import org.jspecify.annotations.Nullable;

/**
 * Sends the code of the setup of the e-mail code ({@link StartEmailCodeSetupUseCase}) again. The
 * code and the failed attempts of the running challenge stay: a resend gives no further guesses.
 * The code verification service limits how often a code is sent and keeps a locked challenge
 * locked. If no challenge runs for the current address of the account, e.g. because the former one
 * expired, a new one is started.
 */
public class ResendEmailCodeSetupUseCase {

  private final CodeVerificationService codeVerificationService;
  private final SetupCodeSender setupCodeSender;

  @Inject
  protected ResendEmailCodeSetupUseCase(
      UserService userService,
      AccessControl accessControl,
      AuthenticationPolicyService policyService,
      CodeVerificationService codeVerificationService,
      EmailCodeSender emailCodeSender) {
    this.codeVerificationService = codeVerificationService;
    this.setupCodeSender =
        new SetupCodeSender(
            userService, accessControl, policyService, codeVerificationService, emailCodeSender);
  }

  /**
   * Sends the code again if the code verification service allows it.
   *
   * @param theme the theme of the e-mail, {@code null} for the one the installation configures
   * @throws com.sitepark.ies.security.core.domain.exception.AuthFactorNotAllowedException if the
   *     e-mail code is switched off
   * @throws com.sitepark.ies.sharedkernel.security.AccessDeniedException if the caller may not
   *     manage the e-mail code of the user or the user does not exist
   * @throws com.sitepark.ies.security.core.domain.exception.NoEmailAddressException if the account
   *     has no e-mail address
   * @throws IllegalStateException if the e-mail could not be sent
   */
  public ResendEmailCodeSetupResult resendEmailCodeSetup(
      String userId, @Nullable EmailMessageThemeIdentifier theme) {
    SetupCodeSender.Setup setup = this.setupCodeSender.setup(userId);
    CodeVerificationResend resend;
    try {
      resend = this.codeVerificationService.resendChallenge(setup.payload());
    } catch (CodeVerificationFailedException e) {
      if (e.getReason() == CodeVerificationFailedException.Reason.LOCKED) {
        return new ResendEmailCodeSetupResult.Locked();
      }
      throw e;
    }
    String challengeId = resend.challenge().challengeId();
    String address = setup.payload().address();
    if (!resend.sendCode()) {
      return new ResendEmailCodeSetupResult.TooSoon(challengeId, address);
    }
    this.setupCodeSender.send(
        setup, resend.challenge(), resend.outcome() == CodeVerificationResend.Outcome.NEW, theme);
    return new ResendEmailCodeSetupResult.Sent(challengeId, address);
  }
}
