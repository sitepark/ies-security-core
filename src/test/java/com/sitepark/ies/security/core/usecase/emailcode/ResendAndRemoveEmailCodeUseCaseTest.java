package com.sitepark.ies.security.core.usecase.emailcode;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import com.sitepark.ies.security.core.domain.exception.EmailCodeNotRequiredException;
import com.sitepark.ies.security.core.domain.service.AccessControl;
import com.sitepark.ies.security.core.domain.service.EmailCodeService;
import com.sitepark.ies.security.core.domain.service.SecurityChangeReporter;
import com.sitepark.ies.security.core.domain.value.AuthenticationRequirement;
import com.sitepark.ies.security.core.domain.value.EmailCodeResend;
import com.sitepark.ies.security.core.domain.value.PartialAuthenticationState;
import com.sitepark.ies.security.core.domain.value.SecurityChangeType;
import com.sitepark.ies.security.core.domain.value.VaultEntryNames;
import com.sitepark.ies.security.core.port.TotpAuthenticationProcessStore;
import com.sitepark.ies.security.core.port.Vault;
import com.sitepark.ies.security.core.port.VaultProvider;
import com.sitepark.ies.sharedkernel.email.EmailMessageThemeIdentifier;
import com.sitepark.ies.sharedkernel.security.AccessDeniedException;
import com.sitepark.ies.sharedkernel.security.AuthMethod;
import com.sitepark.ies.sharedkernel.security.User;
import java.time.Instant;
import java.util.List;
import java.util.Optional;
import org.junit.jupiter.api.Test;

@SuppressWarnings("PMD.UnitTestContainsTooManyAsserts")
class ResendAndRemoveEmailCodeUseCaseTest {

  private final User user = User.builder().id("7").username("peter").lastName("Pan").build();

  private static PartialAuthenticationState state(User user, AuthenticationRequirement req) {
    return new PartialAuthenticationState(
        user, AuthMethod.PASSWORD, List.of(req), Instant.parse("2026-11-17T10:00:00Z"), "p", "c-1");
  }

  @Test
  void testResend() {
    TotpAuthenticationProcessStore store = mock();
    EmailCodeService service = mock();
    when(store.retrieve("p-1"))
        .thenReturn(Optional.of(state(this.user, AuthenticationRequirement.EMAIL_CODE_REQUIRED)));
    when(service.resend(this.user, "c-1", null)).thenReturn(EmailCodeResend.SENT);

    assertEquals(
        EmailCodeResend.SENT,
        new ResendEmailCodeUseCase(store, service).resendEmailCode("p-1"),
        "the code of the login's challenge is sent");
    verify(store, never()).remove(any());
  }

  @Test
  void testResendTooSoonKeepsLogin() {
    TotpAuthenticationProcessStore store = mock();
    EmailCodeService service = mock();
    when(store.retrieve("p-1"))
        .thenReturn(Optional.of(state(this.user, AuthenticationRequirement.EMAIL_CODE_REQUIRED)));
    when(service.resend(this.user, "c-1", null)).thenReturn(EmailCodeResend.TOO_SOON);

    assertEquals(
        EmailCodeResend.TOO_SOON,
        new ResendEmailCodeUseCase(store, service).resendEmailCode("p-1"),
        "within the cooldown nothing is sent");
    verify(store, never()).remove(any());
  }

  private void assertResendEndsLogin(EmailCodeResend outcome) {
    TotpAuthenticationProcessStore store = mock();
    EmailCodeService service = mock();
    when(store.retrieve("p-1"))
        .thenReturn(Optional.of(state(this.user, AuthenticationRequirement.EMAIL_CODE_REQUIRED)));
    when(service.resend(this.user, "c-1", null)).thenReturn(outcome);

    assertEquals(
        outcome,
        new ResendEmailCodeUseCase(store, service).resendEmailCode("p-1"),
        "the outcome is reported");
    verify(store).remove("p-1");
  }

  @Test
  void testResendLockedEndsLogin() {
    this.assertResendEndsLogin(EmailCodeResend.LOCKED);
  }

  @Test
  void testResendExpiredEndsLogin() {
    this.assertResendEndsLogin(EmailCodeResend.EXPIRED);
  }

  @Test
  void testResendWithThemeOfTheLogin() {
    TotpAuthenticationProcessStore store = mock();
    EmailCodeService service = mock();
    EmailMessageThemeIdentifier theme =
        new EmailMessageThemeIdentifier("notification", "infosite6");
    when(store.retrieve("p-1"))
        .thenReturn(
            Optional.of(
                new PartialAuthenticationState(
                    this.user,
                    AuthMethod.PASSWORD,
                    List.of(AuthenticationRequirement.EMAIL_CODE_REQUIRED),
                    Instant.parse("2026-11-17T10:00:00Z"),
                    "p",
                    "c-1",
                    theme)));

    new ResendEmailCodeUseCase(store, service).resendEmailCode("p-1");

    verify(service).resend(this.user, "c-1", theme);
  }

  @Test
  void testResendNotRequired() {
    TotpAuthenticationProcessStore store = mock();
    when(store.retrieve("p-1"))
        .thenReturn(Optional.of(state(this.user, AuthenticationRequirement.TOTP_CODE_REQUIRED)));
    ResendEmailCodeUseCase useCase = new ResendEmailCodeUseCase(store, mock());
    assertThrows(
        EmailCodeNotRequiredException.class,
        () -> useCase.resendEmailCode("p-1"),
        "a login without e-mail code must not send one");
  }

  @Test
  void testRemoveAccessDenied() {
    RemoveEmailCodeUseCase useCase = new RemoveEmailCodeUseCase(mock(), mock(), mock());
    assertThrows(
        AccessDeniedException.class,
        () -> useCase.removeEmailCode("7"),
        "removing must need access");
  }

  @Test
  void testRemove() {
    AccessControl accessControl = mock();
    when(accessControl.isEmailCodeManageable("7")).thenReturn(true);
    Vault vault = mock();
    VaultProvider vaultProvider = mock();
    when(vaultProvider.getUserVault("7")).thenReturn(vault);

    when(vault.hasSecret(VaultEntryNames.EMAIL_CODE_ADDRESS)).thenReturn(true);
    SecurityChangeReporter changeReporter = mock();

    new RemoveEmailCodeUseCase(accessControl, vaultProvider, changeReporter).removeEmailCode("7");

    verify(vault).deleteSecret(VaultEntryNames.EMAIL_CODE_ADDRESS);
    verify(changeReporter).report(SecurityChangeType.EMAIL_CODE_REMOVED, "7", null, null);
  }

  @Test
  void testRemoveWithoutEmailCodeReportsNothing() {
    AccessControl accessControl = mock();
    when(accessControl.isEmailCodeManageable("7")).thenReturn(true);
    Vault vault = mock();
    VaultProvider vaultProvider = mock();
    when(vaultProvider.getUserVault("7")).thenReturn(vault);
    SecurityChangeReporter changeReporter = mock();

    new RemoveEmailCodeUseCase(accessControl, vaultProvider, changeReporter).removeEmailCode("7");

    verify(changeReporter, never()).report(any(), any(), any(), any());
  }
}
