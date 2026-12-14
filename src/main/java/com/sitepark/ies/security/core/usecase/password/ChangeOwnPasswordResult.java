package com.sitepark.ies.security.core.usecase.password;

import com.sitepark.ies.security.core.domain.value.PasswordRuleViolation;
import java.time.Instant;
import java.util.List;
import java.util.Objects;

/** The outcome of {@link ChangeOwnPasswordUseCase}, given as data so clients can tell the cases apart. */
public sealed interface ChangeOwnPasswordResult {

  /** The new password is set. */
  record Changed() implements ChangeOwnPasswordResult {}

  /** The current password does not match; the password is unchanged. */
  record CurrentPasswordMismatch() implements ChangeOwnPasswordResult {}

  /**
   * The user is blocked after too many failed attempts; the password is unchanged and the current
   * password was not checked.
   */
  record TooManyAttempts(Instant blockedUntil) implements ChangeOwnPasswordResult {
    public TooManyAttempts {
      Objects.requireNonNull(blockedUntil, "blockedUntil cannot be null");
    }
  }

  /**
   * The current password matches, but the new password breaks password rules; the password is
   * unchanged.
   */
  record NewPasswordRejected(List<PasswordRuleViolation> violations)
      implements ChangeOwnPasswordResult {
    public NewPasswordRejected {
      violations = List.copyOf(violations);
      if (violations.isEmpty()) {
        throw new IllegalArgumentException("violations cannot be empty");
      }
    }
  }
}
