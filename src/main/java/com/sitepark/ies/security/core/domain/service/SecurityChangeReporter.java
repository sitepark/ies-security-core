package com.sitepark.ies.security.core.domain.service;

import com.sitepark.ies.security.core.domain.value.SecurityChange;
import com.sitepark.ies.security.core.domain.value.SecurityChangeActor;
import com.sitepark.ies.security.core.domain.value.SecurityChangeType;
import com.sitepark.ies.security.core.port.SecurityChangeNotifier;
import com.sitepark.ies.sharedkernel.email.EmailMessageThemeIdentifier;
import com.sitepark.ies.sharedkernel.security.Authentication;
import com.sitepark.ies.sharedkernel.security.UserAuthentication;
import jakarta.inject.Inject;
import jakarta.inject.Provider;
import java.time.Clock;
import java.time.Instant;
import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;
import org.jspecify.annotations.Nullable;

/**
 * Reports a made change of the login credentials or security settings to the {@link
 * SecurityChangeNotifier}. The actor is the user themselves if they are authenticated, someone
 * else otherwise. A failing notifier is logged and never fails the change that is already made.
 */
public class SecurityChangeReporter {

  private static final Logger LOGGER = LogManager.getLogger();

  private final SecurityChangeNotifier notifier;
  private final Provider<Authentication> authenticationProvider;
  private final Clock clock;

  @Inject
  protected SecurityChangeReporter(
      SecurityChangeNotifier notifier, Provider<Authentication> authenticationProvider) {
    this(notifier, authenticationProvider, Clock.systemUTC());
  }

  SecurityChangeReporter(
      SecurityChangeNotifier notifier,
      Provider<Authentication> authenticationProvider,
      Clock clock) {
    this.notifier = notifier;
    this.authenticationProvider = authenticationProvider;
    this.clock = clock;
  }

  /** Reports a change made by the authenticated caller: the user themselves or an administrator. */
  public void report(SecurityChangeType type, String userId, @Nullable String detail) {
    this.report(type, userId, detail, null);
  }

  /**
   * Reports a change made by the authenticated caller: the user themselves or an administrator.
   *
   * @param theme theme of the e-mail that tells the user, as the GUI asks for; {@code null}: the
   *     default theme of the category
   */
  public void report(
      SecurityChangeType type,
      String userId,
      @Nullable String detail,
      @Nullable EmailMessageThemeIdentifier theme) {
    this.notify(type, userId, this.actorOf(userId), detail, theme);
  }

  /** Reports a change made by a password recovery. */
  public void reportRecovery(SecurityChangeType type, String userId) {
    this.notify(type, userId, SecurityChangeActor.RECOVERY, null, null);
  }

  private SecurityChangeActor actorOf(String userId) {
    Authentication authentication = this.authenticationProvider.get();
    if (authentication instanceof UserAuthentication userAuthentication
        && userAuthentication.user().id().equals(userId)) {
      return SecurityChangeActor.SELF;
    }
    return SecurityChangeActor.ADMINISTRATOR;
  }

  // a failing notification must never fail the change that is already made
  @SuppressWarnings("PMD.AvoidCatchingGenericException")
  private void notify(
      SecurityChangeType type,
      String userId,
      SecurityChangeActor actor,
      @Nullable String detail,
      @Nullable EmailMessageThemeIdentifier theme) {
    try {
      this.notifier.notify(
          new SecurityChange(type, userId, Instant.now(this.clock), actor, detail, theme));
    } catch (RuntimeException e) {
      LOGGER.warn("Notifying user {} about {} failed", userId, type, e);
    }
  }
}
