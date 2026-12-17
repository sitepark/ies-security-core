package com.sitepark.ies.security.core.domain.service;

import static org.assertj.core.api.Assertions.assertThatCode;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.doThrow;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;

import com.sitepark.ies.security.core.domain.value.SecurityChange;
import com.sitepark.ies.security.core.domain.value.SecurityChangeActor;
import com.sitepark.ies.security.core.domain.value.SecurityChangeType;
import com.sitepark.ies.security.core.port.SecurityChangeNotifier;
import com.sitepark.ies.sharedkernel.email.EmailMessageThemeIdentifier;
import com.sitepark.ies.sharedkernel.security.Authentication;
import com.sitepark.ies.sharedkernel.security.Identity;
import com.sitepark.ies.sharedkernel.security.User;
import com.sitepark.ies.sharedkernel.security.UserAuthentication;
import jakarta.inject.Provider;
import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

class SecurityChangeReporterTest {

  private static final Instant NOW = Instant.parse("2026-12-15T10:00:00Z");

  private SecurityChangeNotifier notifier;

  private Authentication authentication;

  private SecurityChangeReporter reporter;

  @BeforeEach
  void setUp() {
    this.notifier = mock();
    Provider<Authentication> authenticationProvider = () -> this.authentication;
    this.reporter =
        new SecurityChangeReporter(
            this.notifier, authenticationProvider, Clock.fixed(NOW, ZoneOffset.UTC));
  }

  private static UserAuthentication userAuthentication(String id) {
    User user =
        User.builder()
            .id(id)
            .username("u" + id)
            .lastName("L")
            .identity(Identity.internal())
            .build();
    return UserAuthentication.builder().user(user).build();
  }

  @Test
  void testOwnChangeIsMadeBySelf() {
    this.authentication = userAuthentication("7");

    this.reporter.report(SecurityChangeType.PASSKEY_ADDED, "7", "Laptop");

    verify(this.notifier)
        .notify(
            new SecurityChange(
                SecurityChangeType.PASSKEY_ADDED, "7", NOW, SecurityChangeActor.SELF, "Laptop"));
  }

  @Test
  void testChangeOfOtherUserIsMadeByAdministrator() {
    this.authentication = userAuthentication("1");

    this.reporter.report(SecurityChangeType.PASSWORD_CHANGED, "7", null);

    verify(this.notifier)
        .notify(
            new SecurityChange(
                SecurityChangeType.PASSWORD_CHANGED,
                "7",
                NOW,
                SecurityChangeActor.ADMINISTRATOR,
                null));
  }

  @Test
  void testChangeWithoutAuthenticationIsMadeByAdministrator() {
    SecurityChangeReporter unauthenticated =
        new SecurityChangeReporter(this.notifier, () -> null, Clock.fixed(NOW, ZoneOffset.UTC));

    unauthenticated.report(SecurityChangeType.TOTP_REMOVED, "7", null);

    verify(this.notifier)
        .notify(
            new SecurityChange(
                SecurityChangeType.TOTP_REMOVED,
                "7",
                NOW,
                SecurityChangeActor.ADMINISTRATOR,
                null));
  }

  @Test
  void testThemeOfTheGuiIsPassedOn() {
    this.authentication = userAuthentication("7");
    EmailMessageThemeIdentifier theme = EmailMessageThemeIdentifier.of("notification", "infosite6");

    this.reporter.report(SecurityChangeType.PASSKEY_ADDED, "7", "Laptop", theme);

    verify(this.notifier)
        .notify(
            new SecurityChange(
                SecurityChangeType.PASSKEY_ADDED,
                "7",
                NOW,
                SecurityChangeActor.SELF,
                "Laptop",
                theme));
  }

  @Test
  void testRecoveryChange() {
    this.reporter.reportRecovery(SecurityChangeType.PASSWORD_CHANGED, "7");

    verify(this.notifier)
        .notify(
            new SecurityChange(
                SecurityChangeType.PASSWORD_CHANGED, "7", NOW, SecurityChangeActor.RECOVERY, null));
  }

  @Test
  void testFailingNotifierDoesNotFailTheChange() {
    this.authentication = userAuthentication("7");
    doThrow(new IllegalStateException("mail down")).when(this.notifier).notify(any());

    assertThatCode(() -> this.reporter.report(SecurityChangeType.TOTP_SET_UP, "7", null))
        .as("a failing notification must not fail the change that is already made")
        .doesNotThrowAnyException();
  }
}
