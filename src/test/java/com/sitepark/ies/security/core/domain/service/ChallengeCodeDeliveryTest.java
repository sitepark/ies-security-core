package com.sitepark.ies.security.core.domain.service;

import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;

import com.sitepark.ies.security.core.domain.value.EmailCodeLoginPayload;
import com.sitepark.ies.sharedkernel.email.EmailSendException;
import com.sitepark.ies.sharedkernel.security.CodeVerificationChallenge;
import com.sitepark.ies.sharedkernel.security.CodeVerificationService;
import java.time.Instant;
import org.junit.jupiter.api.Test;

class ChallengeCodeDeliveryTest {

  private static final Instant NOW = Instant.parse("2026-12-14T10:00:00Z");

  private final CodeVerificationService codeVerificationService = mock();

  private static CodeVerificationChallenge challenge(boolean sendCode) {
    return new CodeVerificationChallenge(
        "c-1", 123_456, new EmailCodeLoginPayload("7"), NOW, NOW.plusSeconds(900), 0, sendCode);
  }

  @Test
  void testSentCodeKeepsChallenge() throws Exception {
    ChallengeCodeDelivery.send(
        this.codeVerificationService, challenge(true), "test code", () -> {});
    verify(this.codeVerificationService, never()).discardChallenge(any());
  }

  @Test
  @SuppressWarnings("PMD.UnitTestContainsTooManyAsserts")
  void testFailedNewCodeDiscardsChallengeAndRethrows() {
    EmailSendException failure = new EmailSendException("smtp down");
    EmailSendException thrown =
        assertThrows(
            EmailSendException.class,
            () ->
                ChallengeCodeDelivery.send(
                    this.codeVerificationService,
                    challenge(true),
                    "test code",
                    () -> {
                      throw failure;
                    }),
            "the failure is passed on");
    assertSame(failure, thrown, "the original exception is passed on");
    verify(this.codeVerificationService).discardChallenge("c-1");
  }

  @Test
  @SuppressWarnings("PMD.UnitTestContainsTooManyAsserts")
  void testFailedResendKeepsChallenge() {
    assertThrows(
        EmailSendException.class,
        () ->
            ChallengeCodeDelivery.send(
                this.codeVerificationService,
                challenge(false),
                "test code",
                () -> {
                  throw new EmailSendException("smtp down");
                }),
        "the failure is passed on");
    verify(this.codeVerificationService, never()).discardChallenge(any());
  }

  @Test
  @SuppressWarnings("PMD.UnitTestContainsTooManyAsserts")
  void testFailedCodeDiscardsChallengeIfAsked() {
    assertThrows(
        EmailSendException.class,
        () ->
            ChallengeCodeDelivery.send(
                this.codeVerificationService,
                challenge(false),
                true,
                "test code",
                () -> {
                  throw new EmailSendException("smtp down");
                }),
        "the failure is passed on");
    verify(this.codeVerificationService).discardChallenge("c-1");
  }

  @Test
  @SuppressWarnings("PMD.UnitTestContainsTooManyAsserts")
  void testFailedCodeKeepsChallengeIfAsked() {
    assertThrows(
        EmailSendException.class,
        () ->
            ChallengeCodeDelivery.send(
                this.codeVerificationService,
                challenge(true),
                false,
                "test code",
                () -> {
                  throw new EmailSendException("smtp down");
                }),
        "the failure is passed on");
    verify(this.codeVerificationService, never()).discardChallenge(any());
  }
}
