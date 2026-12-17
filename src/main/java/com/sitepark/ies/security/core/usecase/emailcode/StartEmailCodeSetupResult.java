package com.sitepark.ies.security.core.usecase.emailcode;

import java.util.Objects;

/**
 * The outcome of {@link StartEmailCodeSetupUseCase}.
 *
 * @param challengeId the challenge to confirm
 * @param address the e-mail address the code of the challenge goes to
 */
public record StartEmailCodeSetupResult(String challengeId, String address) {
  public StartEmailCodeSetupResult {
    Objects.requireNonNull(challengeId, "challengeId cannot be null");
    Objects.requireNonNull(address, "address cannot be null");
  }
}
