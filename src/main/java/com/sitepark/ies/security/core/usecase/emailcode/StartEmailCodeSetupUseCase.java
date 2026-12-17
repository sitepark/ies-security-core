package com.sitepark.ies.security.core.usecase.emailcode;

import com.sitepark.ies.security.core.domain.service.AccessControl;
import com.sitepark.ies.security.core.domain.service.AuthenticationPolicyService;
import com.sitepark.ies.security.core.port.EmailCodeSender;
import com.sitepark.ies.security.core.port.UserService;
import com.sitepark.ies.sharedkernel.email.EmailMessageThemeIdentifier;
import com.sitepark.ies.sharedkernel.security.CodeVerificationChallenge;
import com.sitepark.ies.sharedkernel.security.CodeVerificationService;
import jakarta.inject.Inject;
import org.jspecify.annotations.Nullable;

/**
 * Sends a code to the e-mail address of the account; {@link ConfirmEmailCodeSetupUseCase} activates
 * the e-mail code as second factor once the code is entered. The address is confirmed this way, and
 * later codes go to this confirmed address even if the account address changes. A second start
 * while the challenge runs sends no e-mail; {@link ResendEmailCodeSetupUseCase} sends the code again.
 */
public class StartEmailCodeSetupUseCase {

  private final CodeVerificationService codeVerificationService;
  private final SetupCodeSender setupCodeSender;

  @Inject
  protected StartEmailCodeSetupUseCase(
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
   * Returns the challenge to confirm and the address its code goes to; the e-mail uses the theme of
   * the installation.
   */
  public StartEmailCodeSetupResult startEmailCodeSetup(String userId) {
    return this.startEmailCodeSetup(userId, null);
  }

  /**
   * Returns the challenge to confirm and the address its code goes to.
   *
   * @param theme the theme of the e-mail, {@code null} for the one the installation configures
   */
  public StartEmailCodeSetupResult startEmailCodeSetup(
      String userId, @Nullable EmailMessageThemeIdentifier theme) {
    SetupCodeSender.Setup setup = this.setupCodeSender.setup(userId);
    CodeVerificationChallenge challenge =
        this.codeVerificationService.startChallenge(setup.payload());
    if (challenge.sendCode()) {
      this.setupCodeSender.send(setup, challenge, true, theme);
    }
    return new StartEmailCodeSetupResult(challenge.challengeId(), setup.payload().address());
  }
}
