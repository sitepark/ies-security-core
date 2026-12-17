package com.sitepark.ies.security.core.usecase.emailcode;

import static org.junit.jupiter.api.Assertions.assertThrows;

import org.junit.jupiter.api.Test;

class StartEmailCodeSetupResultTest {

  @SuppressWarnings("NullAway")
  @Test
  void testNeedsChallengeId() {
    assertThrows(
        NullPointerException.class,
        () -> new StartEmailCodeSetupResult(null, "p@example.org"),
        "the challenge id is required");
  }

  @SuppressWarnings("NullAway")
  @Test
  void testNeedsAddress() {
    assertThrows(
        NullPointerException.class,
        () -> new StartEmailCodeSetupResult("c-1", null),
        "the address is required");
  }
}
