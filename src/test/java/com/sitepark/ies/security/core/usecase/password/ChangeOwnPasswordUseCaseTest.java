package com.sitepark.ies.security.core.usecase.password;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import com.sitepark.ies.security.core.domain.service.SecurityChangeReporter;
import com.sitepark.ies.security.core.domain.service.SetPasswordService;
import com.sitepark.ies.security.core.domain.value.PasswordRuleViolation;
import com.sitepark.ies.security.core.domain.value.SecurityChangeType;
import com.sitepark.ies.security.core.port.AuthenticationAttemptLimiter;
import com.sitepark.ies.security.core.port.UserService;
import com.sitepark.ies.sharedkernel.security.AccessDeniedException;
import com.sitepark.ies.sharedkernel.security.Authentication;
import com.sitepark.ies.sharedkernel.security.Identity;
import com.sitepark.ies.sharedkernel.security.PasswordEncoder;
import com.sitepark.ies.sharedkernel.security.User;
import com.sitepark.ies.sharedkernel.security.UserAuthentication;
import jakarta.inject.Provider;
import java.time.Instant;
import java.util.List;
import java.util.Optional;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

class ChangeOwnPasswordUseCaseTest {

  private static final User USER =
      User.builder()
          .id("1")
          .username("peterpan")
          .lastName("Pan")
          .identity(Identity.internal())
          .build();

  private Authentication authentication;
  private UserService userService;
  private AuthenticationAttemptLimiter attemptLimiter;
  private SetPasswordService setPasswordService;
  private SecurityChangeReporter changeReporter;

  private ChangeOwnPasswordUseCase useCase;

  @BeforeEach
  void setUp() {
    this.authentication = UserAuthentication.builder().user(USER).build();
    this.userService = mock();
    PasswordEncoder passwordEncoder = mock();
    this.attemptLimiter = mock();
    this.setPasswordService = mock();
    this.changeReporter = mock();

    when(this.attemptLimiter.accept("peterpan")).thenReturn(true);
    when(this.userService.getPasswordHash("1")).thenReturn(Optional.of("hash"));
    when(passwordEncoder.matches("current", "hash")).thenReturn(true);

    Provider<Authentication> authenticationProvider = () -> this.authentication;
    this.useCase =
        new ChangeOwnPasswordUseCase(
            authenticationProvider,
            this.userService,
            passwordEncoder,
            this.attemptLimiter,
            this.setPasswordService,
            this.changeReporter);
  }

  @Test
  void testReturnsChangedIfCurrentPasswordMatches() {
    assertThat(this.useCase.changeOwnPassword("current", "new"))
        .as("a matching current password must lead to the change")
        .isEqualTo(new ChangeOwnPasswordResult.Changed());
  }

  @Test
  void testReportsPasswordChange() {
    this.useCase.changeOwnPassword("current", "new");
    verify(this.changeReporter).report(SecurityChangeType.PASSWORD_CHANGED, "1", null, null);
  }

  @Test
  void testSetsNewPasswordIfCurrentPasswordMatches() {
    this.useCase.changeOwnPassword("current", "new");
    verify(this.setPasswordService).changePassword("1", "new");
  }

  @Test
  void testResetsFailedAttemptsIfCurrentPasswordMatches() {
    this.useCase.changeOwnPassword("current", "new");
    verify(this.attemptLimiter).onSuccessfulLogin("peterpan");
  }

  @Test
  void testReturnsMismatchIfCurrentPasswordIsWrong() {
    assertThat(this.useCase.changeOwnPassword("wrong", "new"))
        .as("a wrong current password must be rejected")
        .isEqualTo(new ChangeOwnPasswordResult.CurrentPasswordMismatch());
  }

  @Test
  void testKeepsPasswordIfCurrentPasswordIsWrong() {
    this.useCase.changeOwnPassword("wrong", "new");
    verify(this.setPasswordService, never()).changePassword(any(), any());
  }

  @Test
  void testCountsWrongCurrentPasswordAsFailedAttempt() {
    this.useCase.changeOwnPassword("wrong", "new");
    verify(this.attemptLimiter).onFailedLogin("peterpan");
  }

  @Test
  void testReturnsMismatchForUserWithoutPasswordHash() {
    when(this.userService.getPasswordHash("1")).thenReturn(Optional.empty());
    assertThat(this.useCase.changeOwnPassword("current", "new"))
        .as("a user without a password has no current password that can match")
        .isEqualTo(new ChangeOwnPasswordResult.CurrentPasswordMismatch());
  }

  @Test
  void testReturnsTooManyAttemptsForBlockedUser() {
    Instant blockedUntil = Instant.parse("2026-12-08T12:00:00Z");
    when(this.attemptLimiter.accept("peterpan")).thenReturn(false);
    when(this.attemptLimiter.getBlockedUntil("peterpan")).thenReturn(blockedUntil);
    assertThat(this.useCase.changeOwnPassword("current", "new"))
        .as("a blocked user must learn until when the block lasts")
        .isEqualTo(new ChangeOwnPasswordResult.TooManyAttempts(blockedUntil));
  }

  @Test
  void testKeepsPasswordForBlockedUserEvenWithMatchingPassword() {
    when(this.attemptLimiter.accept("peterpan")).thenReturn(false);
    when(this.attemptLimiter.getBlockedUntil("peterpan")).thenReturn(Instant.EPOCH);
    this.useCase.changeOwnPassword("current", "new");
    verify(this.setPasswordService, never()).changePassword(any(), any());
  }

  @Test
  void testChangesPasswordIfBlockEndsBetweenAcceptAndBlockedUntil() {
    when(this.attemptLimiter.accept("peterpan")).thenReturn(false);
    when(this.attemptLimiter.getBlockedUntil("peterpan")).thenReturn(null);
    assertThat(this.useCase.changeOwnPassword("current", "new"))
        .as("a block that has just ended must not stop the change")
        .isEqualTo(new ChangeOwnPasswordResult.Changed());
  }

  @Test
  void testRejectsMissingAuthentication() {
    Provider<Authentication> noAuthentication = () -> null;
    ChangeOwnPasswordUseCase unauthenticated =
        new ChangeOwnPasswordUseCase(
            noAuthentication,
            this.userService,
            mock(),
            this.attemptLimiter,
            this.setPasswordService,
            this.changeReporter);
    assertThatThrownBy(() -> unauthenticated.changeOwnPassword("current", "new"))
        .as("without an authenticated user there is no own password")
        .isInstanceOf(AccessDeniedException.class);
  }

  @Test
  void testRejectsNonUserAuthentication() {
    this.authentication = mock(Authentication.class);
    assertThatThrownBy(() -> this.useCase.changeOwnPassword("current", "new"))
        .as("a service authentication has no own password")
        .isInstanceOf(AccessDeniedException.class);
  }

  @Test
  @SuppressWarnings("PMD.UnitTestContainsTooManyAsserts")
  void testRejectsLdapUser() {
    User ldapUser =
        USER.toBuilder().identity(Identity.ldap("1", "cn=peterpan,dc=example,dc=com")).build();
    this.authentication = UserAuthentication.builder().user(ldapUser).build();
    assertThatThrownBy(() -> this.useCase.changeOwnPassword("current", "new"))
        .as("the password of an LDAP user is managed by the directory")
        .isInstanceOf(AccessDeniedException.class);
    verify(this.setPasswordService, never()).changePassword(any(), any());
  }

  @Test
  void testReturnsViolationsOfRejectedNewPassword() {
    when(this.setPasswordService.findViolations(USER, "short"))
        .thenReturn(List.of(PasswordRuleViolation.TOO_SHORT));
    assertThat(this.useCase.changeOwnPassword("current", "short"))
        .as("a new password that breaks a rule must be rejected with its violations")
        .isEqualTo(
            new ChangeOwnPasswordResult.NewPasswordRejected(
                List.of(PasswordRuleViolation.TOO_SHORT)));
  }

  @Test
  void testKeepsPasswordIfNewPasswordIsRejected() {
    when(this.setPasswordService.findViolations(USER, "short"))
        .thenReturn(List.of(PasswordRuleViolation.TOO_SHORT));
    this.useCase.changeOwnPassword("current", "short");
    verify(this.setPasswordService, never()).changePassword(any(), any());
  }

  @Test
  void testRejectsNewPasswordEqualToCurrentPassword() {
    assertThat(this.useCase.changeOwnPassword("current", "current"))
        .as("the new password must differ from the current one")
        .isEqualTo(
            new ChangeOwnPasswordResult.NewPasswordRejected(
                List.of(PasswordRuleViolation.EQUALS_CURRENT_PASSWORD)));
  }

  @Test
  void testReportsAllViolationsTogether() {
    when(this.setPasswordService.findViolations(USER, "current"))
        .thenReturn(List.of(PasswordRuleViolation.TOO_SHORT));
    assertThat(this.useCase.changeOwnPassword("current", "current"))
        .as("rule violations and the current password check are reported together")
        .isEqualTo(
            new ChangeOwnPasswordResult.NewPasswordRejected(
                List.of(
                    PasswordRuleViolation.TOO_SHORT,
                    PasswordRuleViolation.EQUALS_CURRENT_PASSWORD)));
  }

  @Test
  void testDoesNotCheckRulesIfCurrentPasswordIsWrong() {
    this.useCase.changeOwnPassword("wrong", "short");
    verify(this.setPasswordService, never()).findViolations(any(), any());
  }
}
