package com.sitepark.ies.security.core.usecase.emailcode;

import static org.junit.jupiter.api.Assertions.assertThrows;

import org.junit.jupiter.api.Test;

class ResendEmailCodeSetupResultTest {

  @SuppressWarnings("NullAway")
  @Test
  void testSentNeedsChallengeId() {
    assertThrows(
        NullPointerException.class,
        () -> new ResendEmailCodeSetupResult.Sent(null),
        "the challenge id is required");
  }

  @SuppressWarnings("NullAway")
  @Test
  void testTooSoonNeedsChallengeId() {
    assertThrows(
        NullPointerException.class,
        () -> new ResendEmailCodeSetupResult.TooSoon(null),
        "the challenge id is required");
  }
}
