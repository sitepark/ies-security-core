package com.sitepark.ies.security.core.usecase.password;

import com.sitepark.ies.security.core.domain.service.SecurityChangeReporter;
import com.sitepark.ies.security.core.domain.service.SetPasswordService;
import com.sitepark.ies.security.core.domain.value.PasswordRuleViolation;
import com.sitepark.ies.security.core.domain.value.SecurityChangeType;
import com.sitepark.ies.security.core.port.AuthenticationAttemptLimiter;
import com.sitepark.ies.security.core.port.UserService;
import com.sitepark.ies.sharedkernel.email.EmailMessageThemeIdentifier;
import com.sitepark.ies.sharedkernel.security.AccessDeniedException;
import com.sitepark.ies.sharedkernel.security.Authentication;
import com.sitepark.ies.sharedkernel.security.InternalIdentity;
import com.sitepark.ies.sharedkernel.security.PasswordEncoder;
import com.sitepark.ies.sharedkernel.security.User;
import com.sitepark.ies.sharedkernel.security.UserAuthentication;
import jakarta.inject.Inject;
import jakarta.inject.Provider;
import java.time.Instant;
import java.util.EnumSet;
import java.util.List;
import java.util.Optional;
import java.util.Set;
import org.jspecify.annotations.Nullable;

/**
 * Lets the authenticated user replace their own password. The new password is only set if the
 * current password matches.
 *
 * <p>The checks run in this order: block, current password, password rules. A wrong current
 * password counts as a failed login attempt of the user, so the current password
 * cannot be guessed through this use case once the attempt limit is reached. The new password must
 * follow the password rules and must not equal the current one. All outcomes are returned as {@link
 * ChangeOwnPasswordResult}.
 *
 * <p>Only users with an internal identity have a password here; the password of an LDAP user is
 * managed by the directory.
 */
public class ChangeOwnPasswordUseCase {

  private final Provider<Authentication> authenticationProvider;

  private final UserService userService;

  private final PasswordEncoder passwordEncoder;

  private final AuthenticationAttemptLimiter attemptLimiter;

  private final SetPasswordService setPasswordService;

  private final SecurityChangeReporter changeReporter;

  @Inject
  protected ChangeOwnPasswordUseCase(
      Provider<Authentication> authenticationProvider,
      UserService userService,
      PasswordEncoder passwordEncoder,
      AuthenticationAttemptLimiter attemptLimiter,
      SetPasswordService setPasswordService,
      SecurityChangeReporter changeReporter) {
    this.authenticationProvider = authenticationProvider;
    this.userService = userService;
    this.passwordEncoder = passwordEncoder;
    this.attemptLimiter = attemptLimiter;
    this.setPasswordService = setPasswordService;
    this.changeReporter = changeReporter;
  }

  /**
   * As {@link #changeOwnPassword(String, String, EmailMessageThemeIdentifier)}, the e-mail that
   * tells the user about the change in the default theme of its category.
   */
  public ChangeOwnPasswordResult changeOwnPassword(String currentPassword, String newPassword) {
    return this.changeOwnPassword(currentPassword, newPassword, null);
  }

  /**
   * Replaces the password of the authenticated user if {@code currentPassword} matches.
   *
   * @throws AccessDeniedException if no user is authenticated or the user has no internal identity
   */
  public ChangeOwnPasswordResult changeOwnPassword(
      String currentPassword, String newPassword, @Nullable EmailMessageThemeIdentifier theme) {

    User user = this.authenticatedInternalUser();

    Instant blockedUntil = this.blockedUntil(user);
    if (blockedUntil != null) {
      return new ChangeOwnPasswordResult.TooManyAttempts(blockedUntil);
    }

    if (!this.matchesCurrentPassword(user, currentPassword)) {
      this.attemptLimiter.onFailedLogin(user.username());
      return new ChangeOwnPasswordResult.CurrentPasswordMismatch();
    }
    this.attemptLimiter.onSuccessfulLogin(user.username());

    List<PasswordRuleViolation> violations =
        this.setPasswordIfValid(user, currentPassword, newPassword);
    if (!violations.isEmpty()) {
      return new ChangeOwnPasswordResult.NewPasswordRejected(violations);
    }
    this.changeReporter.report(SecurityChangeType.PASSWORD_CHANGED, user.id(), null, theme);
    return new ChangeOwnPasswordResult.Changed();
  }

  private User authenticatedInternalUser() {
    Authentication authentication = this.authenticationProvider.get();
    if (!(authentication instanceof UserAuthentication userAuthentication)) {
      throw new AccessDeniedException("Only an authenticated user can change their own password");
    }

    User user = userAuthentication.user();
    if (!(user.identity() instanceof InternalIdentity)) {
      throw new AccessDeniedException(
          "The password of user " + user.username() + " is not managed by this system");
    }
    return user;
  }

  private @Nullable Instant blockedUntil(User user) {
    if (this.attemptLimiter.accept(user.username())) {
      return null;
    }
    // the block can end between accept() and getBlockedUntil(), then the user may go on
    return this.attemptLimiter.getBlockedUntil(user.username());
  }

  /** Returns the violations of the new password, or stores it and returns an empty list. */
  private List<PasswordRuleViolation> setPasswordIfValid(
      User user, String currentPassword, String newPassword) {
    Set<PasswordRuleViolation> violations = EnumSet.noneOf(PasswordRuleViolation.class);
    violations.addAll(this.setPasswordService.findViolations(user, newPassword));
    if (newPassword.equals(currentPassword)) {
      violations.add(PasswordRuleViolation.EQUALS_CURRENT_PASSWORD);
    }
    if (!violations.isEmpty()) {
      return List.copyOf(violations);
    }
    return this.setPasswordService.changePassword(user.id(), newPassword);
  }

  private boolean matchesCurrentPassword(User user, String currentPassword) {
    Optional<String> passwordHash = this.userService.getPasswordHash(user.id());
    return passwordHash.isPresent()
        && this.passwordEncoder.matches(currentPassword, passwordHash.get());
  }
}
