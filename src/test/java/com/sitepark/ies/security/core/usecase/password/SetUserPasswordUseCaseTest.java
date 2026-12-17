package com.sitepark.ies.security.core.usecase.password;

import static org.assertj.core.api.Assertions.assertThat;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;

import com.sitepark.ies.security.core.domain.service.AccessControl;
import com.sitepark.ies.security.core.domain.service.SecurityChangeReporter;
import com.sitepark.ies.security.core.domain.service.SetPasswordService;
import com.sitepark.ies.security.core.domain.value.PasswordRuleViolation;
import com.sitepark.ies.security.core.domain.value.SecurityChangeType;
import com.sitepark.ies.sharedkernel.email.EmailMessageThemeIdentifier;
import com.sitepark.ies.sharedkernel.security.AccessDeniedException;
import java.util.List;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

class SetUserPasswordUseCaseTest {

  private SetPasswordService setPasswordService;
  private AccessControl accessControl;
  private SecurityChangeReporter changeReporter;

  private SetUserPasswordUseCase useCase;

  @BeforeEach
  void setUp() {
    this.setPasswordService = mock();
    this.accessControl = mock();
    this.changeReporter = mock();

    this.useCase =
        new SetUserPasswordUseCase(
            this.setPasswordService, this.accessControl, this.changeReporter);
  }

  @Test
  void testAccessDenied() {

    when(this.accessControl.isSetPasswordAllowed()).thenReturn(false);

    SetUserPasswordRequest request =
        SetUserPasswordRequest.builder().userId("user123").newPassword("newPass123").build();

    assertThrows(
        AccessDeniedException.class,
        () -> {
          this.useCase.setUserPassword(request);
        },
        "Should throw AccessDeniedException when user is not allowed to set password");
  }

  @Test
  void testVerifyAccessControlCalled() {

    when(this.accessControl.isSetPasswordAllowed()).thenReturn(true);

    SetUserPasswordRequest request =
        SetUserPasswordRequest.builder().userId("user123").newPassword("newPass123").build();

    this.useCase.setUserPassword(request);

    verify(this.accessControl).isSetPasswordAllowed();
  }

  @Test
  void testVerifySetPasswordServiceCalled() {

    when(this.accessControl.isSetPasswordAllowed()).thenReturn(true);

    SetUserPasswordRequest request =
        SetUserPasswordRequest.builder().userId("user123").newPassword("newPass123").build();

    this.useCase.setUserPassword(request);

    verify(this.setPasswordService).setPassword("user123", "newPass123");
  }

  @Test
  void testSetPasswordWithDifferentUserId() {

    when(this.accessControl.isSetPasswordAllowed()).thenReturn(true);

    SetUserPasswordRequest request =
        SetUserPasswordRequest.builder().userId("user456").newPassword("anotherPass").build();

    this.useCase.setUserPassword(request);

    verify(this.setPasswordService).setPassword("user456", "anotherPass");
  }

  @Test
  void testReturnsChangedIfPasswordIsStored() {
    when(this.accessControl.isSetPasswordAllowed()).thenReturn(true);
    when(this.setPasswordService.setPassword("user123", "newPass123")).thenReturn(List.of());

    SetUserPasswordRequest request =
        SetUserPasswordRequest.builder().userId("user123").newPassword("newPass123").build();

    assertThat(this.useCase.setUserPassword(request))
        .as("a stored password must be reported as changed")
        .isEqualTo(new SetUserPasswordResult.Changed());
  }

  @Test
  void testReportsPasswordChange() {
    when(this.accessControl.isSetPasswordAllowed()).thenReturn(true);
    when(this.setPasswordService.setPassword("user123", "newPass123")).thenReturn(List.of());

    this.useCase.setUserPassword(
        SetUserPasswordRequest.builder().userId("user123").newPassword("newPass123").build());

    verify(this.changeReporter).report(SecurityChangeType.PASSWORD_CHANGED, "user123", null, null);
  }

  @Test
  void testPassesThemeToReport() {
    when(this.accessControl.isSetPasswordAllowed()).thenReturn(true);
    when(this.setPasswordService.setPassword("user123", "newPass123")).thenReturn(List.of());
    EmailMessageThemeIdentifier theme = EmailMessageThemeIdentifier.of("notification", "infosite6");

    this.useCase.setUserPassword(
        SetUserPasswordRequest.builder().userId("user123").newPassword("newPass123").build(),
        theme);

    verify(this.changeReporter).report(SecurityChangeType.PASSWORD_CHANGED, "user123", null, theme);
  }

  @Test
  void testReportsNothingIfPasswordIsRejected() {
    when(this.accessControl.isSetPasswordAllowed()).thenReturn(true);
    when(this.setPasswordService.setPassword("user123", "short"))
        .thenReturn(List.of(PasswordRuleViolation.TOO_SHORT));

    this.useCase.setUserPassword(
        SetUserPasswordRequest.builder().userId("user123").newPassword("short").build());

    verifyNoInteractions(this.changeReporter);
  }

  @Test
  void testReturnsViolationsIfPasswordIsRejected() {
    when(this.accessControl.isSetPasswordAllowed()).thenReturn(true);
    when(this.setPasswordService.setPassword("user123", "short"))
        .thenReturn(List.of(PasswordRuleViolation.TOO_SHORT));

    SetUserPasswordRequest request =
        SetUserPasswordRequest.builder().userId("user123").newPassword("short").build();

    assertThat(this.useCase.setUserPassword(request))
        .as("a rejected password must be reported with its violations")
        .isEqualTo(
            new SetUserPasswordResult.NewPasswordRejected(
                List.of(PasswordRuleViolation.TOO_SHORT)));
  }
}
