package com.sitepark.ies.security.core.usecase.password;

import com.sitepark.ies.security.core.domain.exception.FinishPasswordRecoveryException;
import com.sitepark.ies.security.core.domain.service.AuthenticationPolicyService;
import com.sitepark.ies.security.core.domain.service.SetPasswordService;
import com.sitepark.ies.security.core.domain.value.PasswordRuleViolation;
import com.sitepark.ies.security.core.port.UserService;
import com.sitepark.ies.sharedkernel.email.Email;
import com.sitepark.ies.sharedkernel.email.EmailAddress;
import com.sitepark.ies.sharedkernel.email.EmailMessage;
import com.sitepark.ies.sharedkernel.email.EmailMessageTypeIdentifier;
import com.sitepark.ies.sharedkernel.email.EmailSendException;
import com.sitepark.ies.sharedkernel.email.EmailService;
import com.sitepark.ies.sharedkernel.email.ExternalEmailParameters;
import com.sitepark.ies.sharedkernel.email.TemplateEmailMessage;
import com.sitepark.ies.sharedkernel.security.CodeVerificationChallenge;
import com.sitepark.ies.sharedkernel.security.CodeVerificationFailedException;
import com.sitepark.ies.sharedkernel.security.CodeVerificationService;
import com.sitepark.ies.sharedkernel.security.User;
import jakarta.inject.Inject;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;

public class FinishPasswordRecoveryUseCase {

  public static final EmailMessageTypeIdentifier PASSWORD_RECOVERY_CONFIRMATION =
      new EmailMessageTypeIdentifier("notification", "password-recovery-confirmation");

  private final CodeVerificationService codeVerificationService;

  private final UserService userService;

  private final SetPasswordService setPasswordService;

  private final EmailService emailService;

  private final AuthenticationPolicyService policyService;

  @Inject
  FinishPasswordRecoveryUseCase(
      CodeVerificationService codeVerificationService,
      UserService userService,
      SetPasswordService setPasswordService,
      EmailService emailService,
      AuthenticationPolicyService policyService) {
    this.codeVerificationService = codeVerificationService;
    this.userService = userService;
    this.setPasswordService = setPasswordService;
    this.emailService = emailService;
    this.policyService = policyService;
  }

  /**
   * Sets the new password of a recovery if the code is correct and the password follows the password
   * rules.
   *
   * <p>The code is checked first, without using it up. Only then are the policy and the password
   * rules checked, so a wrong code never tells whether the challenge belongs to a real user. A
   * rejected password keeps the code valid, so the user can try another password.
   *
   * @throws CodeVerificationFailedException if the code is wrong, the challenge cannot be finished,
   *     or the policy does not allow the recovery
   * @throws FinishPasswordRecoveryException if the confirmation e-mail cannot be sent
   */
  public FinishPasswordRecoveryResult finishPasswordRecovery(
      FinishPasswordRecoveryRequest request) {
    CodeVerificationChallenge challenge =
        this.codeVerificationService.verifyChallenge(request.challengeId(), request.code());

    if (!(challenge.payload() instanceof PasswordRecoverPayload(String username))) {
      throw new CodeVerificationFailedException("Payload is not PasswordRecoverPayload");
    }

    User user =
        this.userService
            .findByUsername(username)
            .orElseThrow(() -> new CodeVerificationFailedException("User not found"));

    // a code sent before the passkey deadline must not bring the password back afterwards
    if (!this.policyService.isPasswordRecoveryAllowed(user)) {
      throw new CodeVerificationFailedException("Password recovery not allowed by policy");
    }

    // checked before finishChallenge, so a rejected password doesn't use up the code
    List<PasswordRuleViolation> violations =
        this.setPasswordService.findViolations(user, request.newPassword());
    if (!violations.isEmpty()) {
      return new FinishPasswordRecoveryResult.NewPasswordRejected(violations);
    }

    this.codeVerificationService.finishChallenge(request.challengeId(), request.code());

    violations = this.setPasswordService.changePassword(user.id(), request.newPassword());
    if (!violations.isEmpty()) {
      return new FinishPasswordRecoveryResult.NewPasswordRejected(violations);
    }

    // a user without an e-mail address is valid: the password is changed, nothing is sent
    if (user.email() != null) {
      this.sendEmail(request, user);
    }
    return new FinishPasswordRecoveryResult.Finished();
  }

  private void sendEmail(FinishPasswordRecoveryRequest request, User user) {

    EmailMessage message = this.createEmailMessage(request.emailParameters(), user);

    Email email =
        Email.builder()
            .from(request.emailParameters().from())
            .replyTo(configurer -> configurer.set(request.emailParameters().replyTo()))
            .to(
                configurer ->
                    configurer.set(
                        EmailAddress.builder()
                            .address(Objects.requireNonNull(user.email()))
                            .name(user.toDisplayName())
                            .build()))
            .message(message)
            .build();
    try {
      this.emailService.send(email);
    } catch (EmailSendException e) {
      throw new FinishPasswordRecoveryException("Send email failed", e);
    }
  }

  @SuppressWarnings("PMD.UseConcurrentHashMap")
  private TemplateEmailMessage createEmailMessage(ExternalEmailParameters parameters, User user) {
    Map<String, Object> data = new HashMap<>();
    data.put("user", user);

    return TemplateEmailMessage.builder()
        .messageType(PASSWORD_RECOVERY_CONFIRMATION)
        .theme(parameters.theme())
        .lang(parameters.lang())
        .data(configurer -> configurer.putAll(data))
        .build();
  }
}
