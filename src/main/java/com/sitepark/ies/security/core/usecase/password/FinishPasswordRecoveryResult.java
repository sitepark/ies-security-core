package com.sitepark.ies.security.core.usecase.password;

import com.sitepark.ies.security.core.domain.value.PasswordRuleViolation;
import java.util.List;

/** The outcome of {@link FinishPasswordRecoveryUseCase}, given as data so clients can tell the cases apart. */
public sealed interface FinishPasswordRecoveryResult {

  /** The new password is set and the code is used up. */
  record Finished() implements FinishPasswordRecoveryResult {}

  /** The new password breaks password rules; nothing is stored. */
  record NewPasswordRejected(List<PasswordRuleViolation> violations)
      implements FinishPasswordRecoveryResult {
    public NewPasswordRejected {
      violations = List.copyOf(violations);
      if (violations.isEmpty()) {
        throw new IllegalArgumentException("violations cannot be empty");
      }
    }
  }
}
