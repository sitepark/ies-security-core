package com.sitepark.ies.security.core.domain.service;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.doThrow;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import com.sitepark.ies.security.core.domain.value.EmailCodeLoginPayload;
import com.sitepark.ies.security.core.domain.value.EmailCodeResend;
import com.sitepark.ies.security.core.domain.value.EmailCodeVerification;
import com.sitepark.ies.security.core.domain.value.VaultEntryNames;
import com.sitepark.ies.security.core.port.EmailCodeSender;
import com.sitepark.ies.security.core.port.Vault;
import com.sitepark.ies.security.core.port.VaultProvider;
import com.sitepark.ies.sharedkernel.email.EmailMessageThemeIdentifier;
import com.sitepark.ies.sharedkernel.email.EmailSendException;
import com.sitepark.ies.sharedkernel.security.CodeVerificationChallenge;
import com.sitepark.ies.sharedkernel.security.CodeVerificationFailedException;
import com.sitepark.ies.sharedkernel.security.CodeVerificationFailedException.Reason;
import com.sitepark.ies.sharedkernel.security.CodeVerificationResend;
import com.sitepark.ies.sharedkernel.security.CodeVerificationService;
import com.sitepark.ies.sharedkernel.security.User;
import java.time.Instant;
import java.util.Optional;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

@SuppressWarnings("PMD.UnitTestContainsTooManyAsserts")
class EmailCodeServiceTest {

  private static final Instant NOW = Instant.parse("2026-11-17T10:00:00Z");

  private static final EmailMessageThemeIdentifier THEME =
      new EmailMessageThemeIdentifier("notification", "infosite6");

  private final User user = User.builder().id("7").username("peter").lastName("Pan").build();

  private CodeVerificationService codeVerificationService;
  private Vault vault;
  private EmailCodeSender sender;
  private EmailCodeService service;

  @BeforeEach
  void setUp() {
    this.codeVerificationService = mock();
    this.vault = mock();
    this.sender = mock();
    VaultProvider vaultProvider = mock();
    when(vaultProvider.getUserVault("7")).thenReturn(this.vault);
    this.service = new EmailCodeService(this.codeVerificationService, vaultProvider, this.sender);
  }

  private CodeVerificationChallenge challenge(String userId, boolean sendCode) {
    return new CodeVerificationChallenge(
        "c-1", 123_456, new EmailCodeLoginPayload(userId), NOW, NOW.plusSeconds(600), 0, sendCode);
  }

  private void address() {
    when(this.vault.hasSecret(VaultEntryNames.EMAIL_CODE_ADDRESS)).thenReturn(true);
    when(this.vault.loadSecret(VaultEntryNames.EMAIL_CODE_ADDRESS)).thenReturn("peter@example.org");
  }

  @Test
  void testStartLoginWithoutAddress() {
    assertEquals(Optional.empty(), this.service.startLogin(this.user, null), "no address, no code");
  }

  @Test
  void testStartLoginSendsCode() throws Exception {
    this.address();
    CodeVerificationChallenge challenge = this.challenge("7", true);
    when(this.codeVerificationService.startChallenge(any())).thenReturn(challenge);

    this.service.startLogin(this.user, null);

    verify(this.sender).send(this.user, "peter@example.org", challenge, null);
  }

  @Test
  void testStartLoginSendsCodeWithTheme() throws Exception {
    this.address();
    CodeVerificationChallenge challenge = this.challenge("7", true);
    when(this.codeVerificationService.startChallenge(any())).thenReturn(challenge);

    this.service.startLogin(this.user, THEME);

    verify(this.sender).send(this.user, "peter@example.org", challenge, THEME);
  }

  @Test
  void testStartLoginDoesNotSendRunningCodeAgain() throws Exception {
    this.address();
    when(this.codeVerificationService.startChallenge(any())).thenReturn(this.challenge("7", false));

    this.service.startLogin(this.user, null);

    verify(this.sender, never()).send(any(), any(), any(), any());
  }

  private void resendAnswer(String challengeId, CodeVerificationResend.Outcome outcome) {
    when(this.codeVerificationService.resendChallenge(new EmailCodeLoginPayload("7")))
        .thenReturn(
            new CodeVerificationResend(
                new CodeVerificationChallenge(
                    challengeId,
                    123_456,
                    new EmailCodeLoginPayload("7"),
                    NOW,
                    NOW.plusSeconds(600),
                    0,
                    false),
                outcome));
  }

  @Test
  void testResendSendsRunningCode() throws Exception {
    this.address();
    this.resendAnswer("c-1", CodeVerificationResend.Outcome.RESEND);

    assertEquals(
        EmailCodeResend.SENT,
        this.service.resend(this.user, "c-1", THEME),
        "the running code is sent again");
    verify(this.sender).send(eq(this.user), eq("peter@example.org"), any(), eq(THEME));
  }

  @Test
  void testResendTooSoonSendsNothing() throws Exception {
    this.address();
    this.resendAnswer("c-1", CodeVerificationResend.Outcome.TOO_SOON);

    assertEquals(
        EmailCodeResend.TOO_SOON,
        this.service.resend(this.user, "c-1", null),
        "within the cooldown nothing is sent");
    verify(this.sender, never()).send(any(), any(), any(), any());
  }

  @Test
  void testResendLockedSendsNothing() throws Exception {
    this.address();
    when(this.codeVerificationService.resendChallenge(any()))
        .thenThrow(new CodeVerificationFailedException(Reason.LOCKED, "locked"));

    assertEquals(
        EmailCodeResend.LOCKED,
        this.service.resend(this.user, "c-1", null),
        "a locked challenge is not sent again");
    verify(this.sender, never()).send(any(), any(), any(), any());
  }

  @Test
  void testResendOfGoneChallengeDiscardsNewOne() throws Exception {
    this.address();
    this.resendAnswer("c-2", CodeVerificationResend.Outcome.NEW);

    assertEquals(
        EmailCodeResend.EXPIRED,
        this.service.resend(this.user, "c-1", null),
        "the code of a new challenge would not be accepted by the login");
    verify(this.sender, never()).send(any(), any(), any(), any());
    verify(this.codeVerificationService).discardChallenge("c-2");
  }

  @Test
  void testResendOfOtherRunningChallengeKeepsIt() throws Exception {
    this.address();
    this.resendAnswer("c-2", CodeVerificationResend.Outcome.RESEND);

    assertEquals(
        EmailCodeResend.EXPIRED,
        this.service.resend(this.user, "c-1", null),
        "only the challenge of the login is sent");
    verify(this.sender, never()).send(any(), any(), any(), any());
    verify(this.codeVerificationService, never()).discardChallenge(any());
  }

  @Test
  void testResendWithoutAddress() {
    assertEquals(
        EmailCodeResend.EXPIRED,
        this.service.resend(this.user, "c-1", null),
        "without address no code can be sent");
    verify(this.codeVerificationService, never()).resendChallenge(any());
  }

  @Test
  void testFailedLoginCodeDiscardsChallenge() throws Exception {
    this.address();
    CodeVerificationChallenge challenge = this.challenge("7", true);
    when(this.codeVerificationService.startChallenge(any())).thenReturn(challenge);
    doThrow(new EmailSendException("smtp down")).when(this.sender).send(any(), any(), any(), any());

    assertThrows(
        IllegalStateException.class,
        () -> this.service.startLogin(this.user, null),
        "a failed e-mail fails the login");
    verify(this.codeVerificationService).discardChallenge("c-1");
  }

  @Test
  void testFailedResendKeepsChallenge() throws Exception {
    this.address();
    this.resendAnswer("c-1", CodeVerificationResend.Outcome.RESEND);
    doThrow(new EmailSendException("smtp down")).when(this.sender).send(any(), any(), any(), any());

    assertThrows(
        IllegalStateException.class,
        () -> this.service.resend(this.user, "c-1", null),
        "a failed e-mail fails the resend");
    verify(this.codeVerificationService, never()).discardChallenge(any());
  }

  @Test
  void testVerifyWrongCode() {
    when(this.codeVerificationService.finishChallenge("c-1", 1))
        .thenThrow(new CodeVerificationFailedException("wrong"));
    assertEquals(
        EmailCodeVerification.WRONG_CODE,
        this.service.verify(this.user, "c-1", 1),
        "a wrong code must not verify");
  }

  @Test
  void testVerifyLockedCode() {
    when(this.codeVerificationService.finishChallenge("c-1", 123_456))
        .thenThrow(new CodeVerificationFailedException(Reason.LOCKED, "locked"));
    assertEquals(
        EmailCodeVerification.LOCKED,
        this.service.verify(this.user, "c-1", 123_456),
        "a locked challenge refuses the right code too");
  }

  @Test
  void testVerifyExpiredCode() {
    when(this.codeVerificationService.finishChallenge("c-1", 123_456))
        .thenThrow(new CodeVerificationFailedException(Reason.EXPIRED, "expired"));
    assertEquals(
        EmailCodeVerification.EXPIRED,
        this.service.verify(this.user, "c-1", 123_456),
        "an expired challenge is reported as expired");
  }

  @Test
  void testVerifyUnknownChallengeCountsAsExpired() {
    when(this.codeVerificationService.finishChallenge("c-1", 123_456))
        .thenThrow(new CodeVerificationFailedException(Reason.NOT_FOUND, "not found"));
    assertEquals(
        EmailCodeVerification.EXPIRED,
        this.service.verify(this.user, "c-1", 123_456),
        "a challenge that is gone needs a new login, as an expired one");
  }

  @Test
  void testVerifyCodeOfOtherUser() {
    when(this.codeVerificationService.finishChallenge("c-1", 123_456))
        .thenReturn(this.challenge("8", true));
    assertEquals(
        EmailCodeVerification.WRONG_CODE,
        this.service.verify(this.user, "c-1", 123_456),
        "a code of another user must not verify");
  }

  @Test
  void testVerify() {
    when(this.codeVerificationService.finishChallenge("c-1", 123_456))
        .thenReturn(this.challenge("7", true));
    assertEquals(
        EmailCodeVerification.VERIFIED,
        this.service.verify(this.user, "c-1", 123_456),
        "the code of the user must verify");
  }

  @Test
  void testAddress() {
    this.address();
    assertEquals(
        Optional.of("peter@example.org"),
        this.service.address("7"),
        "the confirmed address is returned");
  }

  @Test
  void testNoAddress() {
    assertEquals(Optional.empty(), this.service.address("7"), "no address if not set up");
  }
}
