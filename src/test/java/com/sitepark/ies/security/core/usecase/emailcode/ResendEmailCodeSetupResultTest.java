package com.sitepark.ies.security.core.usecase.emailcode;

import static org.junit.jupiter.api.Assertions.assertThrows;

import org.junit.jupiter.api.Test;

class ResendEmailCodeSetupResultTest {

  @SuppressWarnings("NullAway")
  @Test
  void testSentNeedsChallengeId() {
    assertThrows(
        NullPointerException.class,
        () -> new ResendEmailCodeSetupResult.Sent(null, "p@example.org"),
        "the challenge id is required");
  }

  @SuppressWarnings("NullAway")
  @Test
  void testSentNeedsAddress() {
    assertThrows(
        NullPointerException.class,
        () -> new ResendEmailCodeSetupResult.Sent("c-1", null),
        "the address is required");
  }

  @SuppressWarnings("NullAway")
  @Test
  void testTooSoonNeedsChallengeId() {
    assertThrows(
        NullPointerException.class,
        () -> new ResendEmailCodeSetupResult.TooSoon(null, "p@example.org"),
        "the challenge id is required");
  }

  @SuppressWarnings("NullAway")
  @Test
  void testTooSoonNeedsAddress() {
    assertThrows(
        NullPointerException.class,
        () -> new ResendEmailCodeSetupResult.TooSoon("c-1", null),
        "the address is required");
  }
}
