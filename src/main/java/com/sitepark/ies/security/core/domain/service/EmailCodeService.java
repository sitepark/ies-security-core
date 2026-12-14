package com.sitepark.ies.security.core.domain.service;

import com.sitepark.ies.security.core.domain.value.EmailCodeLoginPayload;
import com.sitepark.ies.security.core.domain.value.EmailCodeVerification;
import com.sitepark.ies.security.core.domain.value.VaultEntryNames;
import com.sitepark.ies.security.core.port.EmailCodeSender;
import com.sitepark.ies.security.core.port.Vault;
import com.sitepark.ies.security.core.port.VaultProvider;
import com.sitepark.ies.sharedkernel.email.EmailMessageThemeIdentifier;
import com.sitepark.ies.sharedkernel.email.EmailSendException;
import com.sitepark.ies.sharedkernel.security.CodeVerificationChallenge;
import com.sitepark.ies.sharedkernel.security.CodeVerificationFailedException;
import com.sitepark.ies.sharedkernel.security.CodeVerificationService;
import com.sitepark.ies.sharedkernel.security.User;
import jakarta.inject.Inject;
import java.util.Optional;
import org.jspecify.annotations.Nullable;

/**
 * Sends and checks the e-mail codes of logins. The codes go to the address the user confirmed when
 * setting up the e-mail code. The code verification service keeps one challenge per user, limits the
 * attempts and does not send the code of a running challenge again by itself. A failed e-mail is
 * handled by {@link ChallengeCodeDelivery}.
 */
public class EmailCodeService {

  private final CodeVerificationService codeVerificationService;
  private final VaultProvider vaultProvider;
  private final EmailCodeSender emailCodeSender;

  @Inject
  protected EmailCodeService(
      CodeVerificationService codeVerificationService,
      VaultProvider vaultProvider,
      EmailCodeSender emailCodeSender) {
    this.codeVerificationService = codeVerificationService;
    this.vaultProvider = vaultProvider;
    this.emailCodeSender = emailCodeSender;
  }

  /**
   * Starts the challenge of a login and sends its code; empty if the user has no confirmed address.
   *
   * @param theme the theme of the e-mail, {@code null} for the one the installation configures
   */
  public Optional<String> startLogin(User user, @Nullable EmailMessageThemeIdentifier theme) {
    return this.address(user.id())
        .map(address -> this.start(user, address, false, theme).challengeId());
  }

  /**
   * Sends the code of the running challenge of the user again.
   *
   * @param theme the theme of the e-mail, {@code null} for the one the installation configures
   */
  public void resend(User user, @Nullable EmailMessageThemeIdentifier theme) {
    this.address(user.id()).ifPresent(address -> this.start(user, address, true, theme));
  }

  /**
   * Checks the code of the challenge of a login of the user. A code of another user's challenge
   * counts as wrong code.
   */
  public EmailCodeVerification verify(User user, String challengeId, int code) {
    CodeVerificationChallenge challenge;
    try {
      challenge = this.codeVerificationService.finishChallenge(challengeId, code);
    } catch (CodeVerificationFailedException e) {
      return switch (e.getReason()) {
        case LOCKED -> EmailCodeVerification.LOCKED;
        case EXPIRED, NOT_FOUND -> EmailCodeVerification.EXPIRED;
        case INVALID_CODE -> EmailCodeVerification.WRONG_CODE;
      };
    }
    return challenge.payload() instanceof EmailCodeLoginPayload(String userId)
            && userId.equals(user.id())
        ? EmailCodeVerification.VERIFIED
        : EmailCodeVerification.WRONG_CODE;
  }

  private CodeVerificationChallenge start(
      User user, String address, boolean resend, @Nullable EmailMessageThemeIdentifier theme) {
    CodeVerificationChallenge challenge =
        this.codeVerificationService.startChallenge(new EmailCodeLoginPayload(user.id()));
    if (challenge.sendCode() || resend) {
      try {
        ChallengeCodeDelivery.send(
            this.codeVerificationService,
            challenge,
            "login code to user "
                + user.id()
                + " (theme "
                + (theme == null ? "default" : theme)
                + ")",
            () -> this.emailCodeSender.send(user, address, challenge, theme));
      } catch (EmailSendException e) {
        throw new IllegalStateException("Sending the login code failed", e);
      }
    }
    return challenge;
  }

  /**
   * The address the login codes of the user go to: the one confirmed when setting up the e-mail
   * code; empty if the e-mail code is not set up. It does not follow later changes of the account
   * address.
   */
  public Optional<String> address(String userId) {
    Vault vault = this.vaultProvider.getUserVault(userId);
    if (!vault.hasSecret(VaultEntryNames.EMAIL_CODE_ADDRESS)) {
      return Optional.empty();
    }
    return Optional.of(vault.loadSecret(VaultEntryNames.EMAIL_CODE_ADDRESS));
  }
}
