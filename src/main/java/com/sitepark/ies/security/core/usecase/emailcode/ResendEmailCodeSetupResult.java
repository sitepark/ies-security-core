package com.sitepark.ies.security.core.usecase.emailcode;

import java.util.Objects;

/**
 * The outcome of {@link ResendEmailCodeSetupUseCase}, given as data so clients can tell the cases
 * apart.
 */
public sealed interface ResendEmailCodeSetupResult {

  /**
   * The code was sent.
   *
   * @param challengeId the challenge to confirm; a new one if the former one had expired or the
   *     address of the account has changed
   */
  record Sent(String challengeId) implements ResendEmailCodeSetupResult {
    public Sent {
      Objects.requireNonNull(challengeId, "challengeId cannot be null");
    }
  }

  /**
   * Nothing was sent: the code of the challenge was sent shortly before.
   *
   * @param challengeId the challenge to confirm
   */
  record TooSoon(String challengeId) implements ResendEmailCodeSetupResult {
    public TooSoon {
      Objects.requireNonNull(challengeId, "challengeId cannot be null");
    }
  }

  /**
   * Nothing was sent: the challenge is locked after too many wrong codes and refuses every code
   * until it expires. A resend or start after that starts a new challenge.
   */
  record Locked() implements ResendEmailCodeSetupResult {}
}
