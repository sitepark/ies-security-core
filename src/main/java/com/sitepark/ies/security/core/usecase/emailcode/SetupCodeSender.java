package com.sitepark.ies.security.core.usecase.emailcode;

import com.sitepark.ies.security.core.domain.exception.NoEmailAddressException;
import com.sitepark.ies.security.core.domain.service.AccessControl;
import com.sitepark.ies.security.core.domain.service.AuthenticationPolicyService;
import com.sitepark.ies.security.core.domain.service.ChallengeCodeDelivery;
import com.sitepark.ies.security.core.domain.value.AuthFactorType;
import com.sitepark.ies.security.core.domain.value.EmailCodeSetupPayload;
import com.sitepark.ies.security.core.port.EmailCodeSender;
import com.sitepark.ies.security.core.port.UserService;
import com.sitepark.ies.sharedkernel.email.EmailMessageThemeIdentifier;
import com.sitepark.ies.sharedkernel.email.EmailSendException;
import com.sitepark.ies.sharedkernel.security.AccessDeniedException;
import com.sitepark.ies.sharedkernel.security.CodeVerificationChallenge;
import com.sitepark.ies.sharedkernel.security.CodeVerificationService;
import com.sitepark.ies.sharedkernel.security.User;
import org.jspecify.annotations.Nullable;

/**
 * The checks and the e-mail shared by {@link StartEmailCodeSetupUseCase} and {@link
 * ResendEmailCodeSetupUseCase}.
 */
final class SetupCodeSender {

  private final UserService userService;
  private final AccessControl accessControl;
  private final AuthenticationPolicyService policyService;
  private final CodeVerificationService codeVerificationService;
  private final EmailCodeSender emailCodeSender;

  SetupCodeSender(
      UserService userService,
      AccessControl accessControl,
      AuthenticationPolicyService policyService,
      CodeVerificationService codeVerificationService,
      EmailCodeSender emailCodeSender) {
    this.userService = userService;
    this.accessControl = accessControl;
    this.policyService = policyService;
    this.codeVerificationService = codeVerificationService;
    this.emailCodeSender = emailCodeSender;
  }

  /**
   * The payload of the setup of the user, with the current address of the account.
   *
   * @throws com.sitepark.ies.security.core.domain.exception.AuthFactorNotAllowedException if the
   *     e-mail code is switched off
   * @throws AccessDeniedException if the caller may not manage the e-mail code of the user or the
   *     user does not exist
   * @throws NoEmailAddressException if the account has no e-mail address
   */
  Setup setup(String userId) {
    this.policyService.requireFactorAllowed(AuthFactorType.EMAIL_CODE);
    if (!this.accessControl.isEmailCodeManageable(userId)) {
      throw new AccessDeniedException(
          "Setting up the e-mail code is not allowed for user: " + userId);
    }
    User user =
        this.userService
            .findById(userId)
            .orElseThrow(
                () ->
                    new AccessDeniedException(
                        "Setting up the e-mail code is not allowed for user: " + userId));
    String address = user.email();
    if (address == null || address.isBlank()) {
      throw new NoEmailAddressException(userId);
    }
    return new Setup(user, new EmailCodeSetupPayload(userId, address));
  }

  /**
   * Sends the code of the challenge to the address of the payload.
   *
   * @param discardOnFailure {@code true} for a new challenge, see {@link ChallengeCodeDelivery}
   * @param theme the theme of the e-mail, {@code null} for the one the installation configures
   * @throws IllegalStateException if the e-mail could not be sent
   */
  void send(
      Setup setup,
      CodeVerificationChallenge challenge,
      boolean discardOnFailure,
      @Nullable EmailMessageThemeIdentifier theme) {
    User user = setup.user();
    String address = setup.payload().address();
    try {
      ChallengeCodeDelivery.send(
          this.codeVerificationService,
          challenge,
          discardOnFailure,
          "code to set up the e-mail code to user "
              + user.id()
              + " (theme "
              + (theme == null ? "default" : theme)
              + ")",
          () -> this.emailCodeSender.send(user, address, challenge, theme));
    } catch (EmailSendException e) {
      throw new IllegalStateException("Sending the code to set up the e-mail code failed", e);
    }
  }

  /** The user to set up and the payload of the challenge. */
  record Setup(User user, EmailCodeSetupPayload payload) {}
}
