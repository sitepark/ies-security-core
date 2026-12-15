package com.sitepark.ies.security.core.domain.entity;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;

import java.time.Instant;
import org.junit.jupiter.api.Test;

class WebAuthnRegisteredCredentialTest {

  @Test
  void testUse() {
    Instant usedAt = Instant.parse("2026-12-15T09:30:00Z");
    WebAuthnRegisteredCredential credential =
        new WebAuthnRegisteredCredential(
            "1",
            "Laptop",
            Instant.parse("2024-01-01T10:00:00Z"),
            "ea9b8d66-4d01-1d21-3ce4-b6b48cb575d4",
            usedAt,
            "Mozilla/5.0",
            true);

    assertEquals(usedAt, credential.lastUsedAt(), "lastUsedAt should be the given time");
  }

  private static WebAuthnRegisteredCredential oldPasskey() {
    return new WebAuthnRegisteredCredential(
        "1", null, Instant.parse("2024-01-01T10:00:00Z"), null, null, null, null);
  }

  @Test
  void testNeverUsed() {
    assertNull(oldPasskey().lastUsedAt(), "a passkey that was never used has no lastUsedAt");
  }

  @Test
  void testWithoutName() {
    assertNull(oldPasskey().name(), "a passkey can have no name");
  }

  @Test
  void testBackupEligibleUnknown() {
    assertNull(oldPasskey().backupEligible(), "an old passkey has no backup eligible flag");
  }
}
