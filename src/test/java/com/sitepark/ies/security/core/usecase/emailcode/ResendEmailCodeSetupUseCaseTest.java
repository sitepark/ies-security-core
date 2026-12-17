package com.sitepark.ies.security.core.usecase.emailcode;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.doThrow;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import com.sitepark.ies.security.core.domain.exception.AuthFactorNotAllowedException;
import com.sitepark.ies.security.core.domain.exception.NoEmailAddressException;
import com.sitepark.ies.security.core.domain.service.AccessControl;
import com.sitepark.ies.security.core.domain.service.AuthenticationPolicyService;
import com.sitepark.ies.security.core.domain.value.AuthFactorType;
import com.sitepark.ies.security.core.domain.value.EmailCodeSetupPayload;
import com.sitepark.ies.security.core.port.EmailCodeSender;
import com.sitepark.ies.security.core.port.UserService;
import com.sitepark.ies.sharedkernel.email.EmailMessageThemeIdentifier;
import com.sitepark.ies.sharedkernel.email.EmailSendException;
import com.sitepark.ies.sharedkernel.security.AccessDeniedException;
import com.sitepark.ies.sharedkernel.security.CodeVerificationChallenge;
import com.sitepark.ies.sharedkernel.security.CodeVerificationFailedException;
import com.sitepark.ies.sharedkernel.security.CodeVerificationResend;
import com.sitepark.ies.sharedkernel.security.CodeVerificationService;
import com.sitepark.ies.sharedkernel.security.User;
import java.time.Instant;
import java.util.Optional;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

@SuppressWarnings("PMD.UnitTestContainsTooManyAsserts")
class ResendEmailCodeSetupUseCaseTest {

  private static final EmailMessageThemeIdentifier THEME =
      new EmailMessageThemeIdentifier("notification", "infosite6");

  private static final Instant NOW = Instant.parse("2026-12-14T10:00:00Z");

  private static final EmailCodeSetupPayload PAYLOAD =
      new EmailCodeSetupPayload("7", "p@example.org");

  private static final CodeVerificationChallenge CHALLENGE =
      new CodeVerificationChallenge("c-1", 123_456, PAYLOAD, NOW, NOW.plusSeconds(900), 0, false);

  private final User user =
      User.builder().id("7").username("peter").lastName("Pan").email("p@example.org").build();

  private UserService userService;
  private AccessControl accessControl;
  private AuthenticationPolicyService policyService;
  private CodeVerificationService codeVerificationService;
  private EmailCodeSender sender;
  private ResendEmailCodeSetupUseCase useCase;

  @BeforeEach
  void setUp() {
    this.userService = mock();
    this.accessControl = mock();
    this.policyService = mock();
    this.codeVerificationService = mock();
    this.sender = mock();
    this.useCase =
        new ResendEmailCodeSetupUseCase(
            this.userService,
            this.accessControl,
            this.policyService,
            this.codeVerificationService,
            this.sender);
  }

  private void allowed() {
    when(this.accessControl.isEmailCodeManageable("7")).thenReturn(true);
    when(this.userService.findById("7")).thenReturn(Optional.of(this.user));
  }

  private void outcome(CodeVerificationResend.Outcome outcome) {
    when(this.codeVerificationService.resendChallenge(PAYLOAD))
        .thenReturn(new CodeVerificationResend(CHALLENGE, outcome));
  }

  @Test
  void testNewSends() throws Exception {
    this.allowed();
    this.outcome(CodeVerificationResend.Outcome.NEW);
    assertEquals(
        new ResendEmailCodeSetupResult.Sent("c-1", "p@example.org"),
        this.useCase.resendEmailCodeSetup("7", null),
        "the code of a new challenge is sent");
    verify(this.sender).send(this.user, "p@example.org", CHALLENGE, null);
  }

  @Test
  void testResendSends() throws Exception {
    this.allowed();
    this.outcome(CodeVerificationResend.Outcome.RESEND);
    assertEquals(
        new ResendEmailCodeSetupResult.Sent("c-1", "p@example.org"),
        this.useCase.resendEmailCodeSetup("7", null),
        "the code of the running challenge is sent again");
    verify(this.sender).send(this.user, "p@example.org", CHALLENGE, null);
  }

  @Test
  void testThemeIsPassedOn() throws Exception {
    this.allowed();
    this.outcome(CodeVerificationResend.Outcome.RESEND);
    this.useCase.resendEmailCodeSetup("7", THEME);
    verify(this.sender).send(this.user, "p@example.org", CHALLENGE, THEME);
  }

  @Test
  void testFailedNewDiscardsChallenge() throws Exception {
    this.allowed();
    this.outcome(CodeVerificationResend.Outcome.NEW);
    doThrow(new EmailSendException("smtp down")).when(this.sender).send(any(), any(), any(), any());
    assertThrows(
        IllegalStateException.class,
        () -> this.useCase.resendEmailCodeSetup("7", null),
        "a failed e-mail fails the resend");
    verify(this.codeVerificationService).discardChallenge("c-1");
  }

  @Test
  void testFailedResendKeepsChallenge() throws Exception {
    this.allowed();
    this.outcome(CodeVerificationResend.Outcome.RESEND);
    doThrow(new EmailSendException("smtp down")).when(this.sender).send(any(), any(), any(), any());
    assertThrows(
        IllegalStateException.class,
        () -> this.useCase.resendEmailCodeSetup("7", null),
        "a failed e-mail fails the resend");
    verify(this.codeVerificationService, never()).discardChallenge(any());
  }

  @Test
  void testTooSoonSendsNothing() throws Exception {
    this.allowed();
    this.outcome(CodeVerificationResend.Outcome.TOO_SOON);
    assertEquals(
        new ResendEmailCodeSetupResult.TooSoon("c-1", "p@example.org"),
        this.useCase.resendEmailCodeSetup("7", null),
        "within the cooldown nothing is sent");
    verify(this.sender, never()).send(any(), any(), any(), any());
  }

  @Test
  void testLocked() throws Exception {
    this.allowed();
    when(this.codeVerificationService.resendChallenge(PAYLOAD))
        .thenThrow(
            new CodeVerificationFailedException(
                CodeVerificationFailedException.Reason.LOCKED, "locked"));
    assertEquals(
        new ResendEmailCodeSetupResult.Locked(),
        this.useCase.resendEmailCodeSetup("7", null),
        "a locked challenge is reported");
    verify(this.sender, never()).send(any(), any(), any(), any());
  }

  @Test
  void testOtherFailureIsPassedOn() {
    this.allowed();
    when(this.codeVerificationService.resendChallenge(PAYLOAD))
        .thenThrow(
            new CodeVerificationFailedException(
                CodeVerificationFailedException.Reason.EXPIRED, "expired"));
    assertThrows(
        CodeVerificationFailedException.class,
        () -> this.useCase.resendEmailCodeSetup("7", null),
        "only a lock is reported as result");
  }

  @Test
  void testNotAllowed() {
    doThrow(new AuthFactorNotAllowedException(AuthFactorType.EMAIL_CODE))
        .when(this.policyService)
        .requireFactorAllowed(AuthFactorType.EMAIL_CODE);
    assertThrows(
        AuthFactorNotAllowedException.class,
        () -> this.useCase.resendEmailCodeSetup("7", null),
        "a switched-off e-mail code must not be sent");
  }

  @Test
  void testAccessDenied() {
    assertThrows(
        AccessDeniedException.class,
        () -> this.useCase.resendEmailCodeSetup("7", null),
        "another user without full access must not resend");
    verify(this.codeVerificationService, never()).resendChallenge(any());
  }

  @Test
  void testUnknownUser() {
    when(this.accessControl.isEmailCodeManageable("7")).thenReturn(true);
    assertThrows(
        AccessDeniedException.class,
        () -> this.useCase.resendEmailCodeSetup("7", null),
        "an unknown user is refused");
  }

  @Test
  void testNoEmailAddress() {
    when(this.accessControl.isEmailCodeManageable("7")).thenReturn(true);
    when(this.userService.findById("7"))
        .thenReturn(Optional.of(User.builder().id("7").username("peter").lastName("Pan").build()));
    assertThrows(
        NoEmailAddressException.class,
        () -> this.useCase.resendEmailCodeSetup("7", null),
        "a user without e-mail address cannot use the e-mail code");
  }
}
