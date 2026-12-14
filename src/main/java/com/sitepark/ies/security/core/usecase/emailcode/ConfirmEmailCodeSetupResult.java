package com.sitepark.ies.security.core.usecase.emailcode;

import com.sitepark.ies.sharedkernel.security.CodeVerificationFailedException;
import java.util.Objects;

/**
 * The outcome of {@link ConfirmEmailCodeSetupUseCase}, given as data so clients can tell the cases
 * apart.
 */
public sealed interface ConfirmEmailCodeSetupResult {

  /** The e-mail code is active now. */
  record Confirmed() implements ConfirmEmailCodeSetupResult {}

  /**
   * The code was not accepted; the factors of the user are unchanged. A challenge of another user
   * counts as {@link CodeVerificationFailedException.Reason#NOT_FOUND}.
   */
  record CodeRejected(CodeVerificationFailedException.Reason reason)
      implements ConfirmEmailCodeSetupResult {
    public CodeRejected {
      Objects.requireNonNull(reason, "reason cannot be null");
    }
  }
}
