package com.sitepark.ies.security.core.usecase.password;

import com.sitepark.ies.security.core.domain.value.PasswordRuleViolation;
import java.util.List;

/** The outcome of {@link SetUserPasswordUseCase}, given as data so clients can tell the cases apart. */
public sealed interface SetUserPasswordResult {

  /** The new password is set. */
  record Changed() implements SetUserPasswordResult {}

  /** The new password breaks password rules; nothing is stored. */
  record NewPasswordRejected(List<PasswordRuleViolation> violations)
      implements SetUserPasswordResult {
    public NewPasswordRejected {
      violations = List.copyOf(violations);
      if (violations.isEmpty()) {
        throw new IllegalArgumentException("violations cannot be empty");
      }
    }
  }
}
