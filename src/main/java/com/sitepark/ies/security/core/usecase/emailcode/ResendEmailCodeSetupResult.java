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
   * @param address the e-mail address the code went to
   */
  record Sent(String challengeId, String address) implements ResendEmailCodeSetupResult {
    public Sent {
      Objects.requireNonNull(challengeId, "challengeId cannot be null");
      Objects.requireNonNull(address, "address cannot be null");
    }
  }

  /**
   * Nothing was sent: the code of the challenge was sent shortly before.
   *
   * @param challengeId the challenge to confirm
   * @param address the e-mail address the code of the challenge went to
   */
  record TooSoon(String challengeId, String address) implements ResendEmailCodeSetupResult {
    public TooSoon {
      Objects.requireNonNull(challengeId, "challengeId cannot be null");
      Objects.requireNonNull(address, "address cannot be null");
    }
  }

  /**
   * Nothing was sent: the challenge is locked after too many wrong codes and refuses every code
   * until it expires. A resend or start after that starts a new challenge.
   */
  record Locked() implements ResendEmailCodeSetupResult {}
}
