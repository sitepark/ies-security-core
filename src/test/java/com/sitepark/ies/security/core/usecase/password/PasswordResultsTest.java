package com.sitepark.ies.security.core.usecase.password;

import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.util.List;
import org.junit.jupiter.api.Test;

class PasswordResultsTest {

  @Test
  void testChangeOwnRejectedNeedsViolations() {
    assertThatThrownBy(() -> new ChangeOwnPasswordResult.NewPasswordRejected(List.of()))
        .isInstanceOf(IllegalArgumentException.class);
  }

  @Test
  void testSetUserRejectedNeedsViolations() {
    assertThatThrownBy(() -> new SetUserPasswordResult.NewPasswordRejected(List.of()))
        .isInstanceOf(IllegalArgumentException.class);
  }

  @Test
  void testFinishRecoveryRejectedNeedsViolations() {
    assertThatThrownBy(() -> new FinishPasswordRecoveryResult.NewPasswordRejected(List.of()))
        .isInstanceOf(IllegalArgumentException.class);
  }
}
