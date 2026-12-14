package com.sitepark.ies.security.core.domain.service;

import com.sitepark.ies.sharedkernel.email.EmailSendException;
import com.sitepark.ies.sharedkernel.security.CodeVerificationChallenge;
import com.sitepark.ies.sharedkernel.security.CodeVerificationService;
import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;

/**
 * Sends the code of a challenge and handles a failed e-mail the same way for every challenge.
 *
 * <p>The code verification service keeps a running challenge and does not send its code again by
 * itself. If the code of a new challenge could not be sent, the challenge is therefore discarded:
 * the next request starts a new challenge and tries to send again, and fails again as long as no
 * e-mail can be sent, instead of waiting silently for a code that never went out. A challenge whose
 * code is sent again keeps running, its code may have been sent before. Whether a challenge is new
 * is told by {@link CodeVerificationChallenge#sendCode()}, or explicitly by the caller where that
 * flag does not tell it, e.g. after {@link CodeVerificationService#resendChallenge}. Every failure
 * is logged with the challenge and what was sent to whom, so that it can be analyzed.
 */
public final class ChallengeCodeDelivery {

  private static final Logger LOGGER = LogManager.getLogger();

  /** Sends the e-mail with the code. */
  @FunctionalInterface
  public interface Sending {
    void send() throws EmailSendException;
  }

  private ChallengeCodeDelivery() {}

  /**
   * Sends the code; on failure logs it, discards a new challenge and rethrows the exception. The
   * challenge counts as new if its {@link CodeVerificationChallenge#sendCode() sendCode} flag is
   * set.
   *
   * @param description what is sent to whom, for the log, e.g. {@code login code to user 7}
   */
  public static void send(
      CodeVerificationService codeVerificationService,
      CodeVerificationChallenge challenge,
      String description,
      Sending sending)
      throws EmailSendException {
    send(codeVerificationService, challenge, challenge.sendCode(), description, sending);
  }

  /**
   * Sends the code; on failure logs it, discards the challenge if asked to and rethrows the
   * exception.
   *
   * @param discardOnFailure {@code true} for a new challenge, which is discarded if its code cannot
   *     be sent; {@code false} for a running challenge, which stays
   * @param description what is sent to whom, for the log, e.g. {@code login code to user 7}
   */
  public static void send(
      CodeVerificationService codeVerificationService,
      CodeVerificationChallenge challenge,
      boolean discardOnFailure,
      String description,
      Sending sending)
      throws EmailSendException {
    try {
      sending.send();
    } catch (EmailSendException e) {
      if (discardOnFailure) {
        codeVerificationService.discardChallenge(challenge.challengeId());
      }
      if (LOGGER.isErrorEnabled()) {
        LOGGER.error(
            "Sending the {} failed (challenge {}); {}",
            description,
            challenge.challengeId(),
            discardOnFailure
                ? "the challenge is discarded, the next try sends a new code"
                : "the running challenge stays",
            e);
      }
      throw e;
    }
  }
}
