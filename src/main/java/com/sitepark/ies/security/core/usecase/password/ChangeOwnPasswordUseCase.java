package com.sitepark.ies.security.core.usecase.password;

import com.sitepark.ies.security.core.domain.service.SetPasswordService;
import com.sitepark.ies.security.core.port.AuthenticationAttemptLimiter;
import com.sitepark.ies.security.core.port.UserService;
import com.sitepark.ies.sharedkernel.security.AccessDeniedException;
import com.sitepark.ies.sharedkernel.security.Authentication;
import com.sitepark.ies.sharedkernel.security.InternalIdentity;
import com.sitepark.ies.sharedkernel.security.PasswordEncoder;
import com.sitepark.ies.sharedkernel.security.User;
import com.sitepark.ies.sharedkernel.security.UserAuthentication;
import jakarta.inject.Inject;
import jakarta.inject.Provider;
import java.time.Instant;
import java.util.Optional;

/**
 * Lets the authenticated user replace their own password. The new password is only set if the
 * current password matches.
 *
 * <p>A wrong current password counts as a failed login attempt of the user, so the current password
 * cannot be guessed through this use case once the attempt limit is reached. Both outcomes are
 * returned as {@link ChangeOwnPasswordResult}.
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

  @Inject
  protected ChangeOwnPasswordUseCase(
      Provider<Authentication> authenticationProvider,
      UserService userService,
      PasswordEncoder passwordEncoder,
      AuthenticationAttemptLimiter attemptLimiter,
      SetPasswordService setPasswordService) {
    this.authenticationProvider = authenticationProvider;
    this.userService = userService;
    this.passwordEncoder = passwordEncoder;
    this.attemptLimiter = attemptLimiter;
    this.setPasswordService = setPasswordService;
  }

  /**
   * Replaces the password of the authenticated user if {@code currentPassword} matches.
   *
   * @throws AccessDeniedException if no user is authenticated or the user has no internal identity
   */
  public ChangeOwnPasswordResult changeOwnPassword(String currentPassword, String newPassword) {

    Authentication authentication = this.authenticationProvider.get();
    if (!(authentication instanceof UserAuthentication userAuthentication)) {
      throw new AccessDeniedException("Only an authenticated user can change their own password");
    }

    User user = userAuthentication.user();
    if (!(user.identity() instanceof InternalIdentity)) {
      throw new AccessDeniedException(
          "The password of user " + user.username() + " is not managed by this system");
    }

    if (!this.attemptLimiter.accept(user.username())) {
      // the block can end between accept() and getBlockedUntil(), then the user may go on
      Instant blockedUntil = this.attemptLimiter.getBlockedUntil(user.username());
      if (blockedUntil != null) {
        return new ChangeOwnPasswordResult.TooManyAttempts(blockedUntil);
      }
    }

    if (!this.matchesCurrentPassword(user, currentPassword)) {
      this.attemptLimiter.onFailedLogin(user.username());
      return new ChangeOwnPasswordResult.CurrentPasswordMismatch();
    }
    this.attemptLimiter.onSuccessfulLogin(user.username());

    this.setPasswordService.setPassword(user.id(), newPassword);
    return new ChangeOwnPasswordResult.Changed();
  }

  private boolean matchesCurrentPassword(User user, String currentPassword) {
    Optional<String> passwordHash = this.userService.getPasswordHash(user.id());
    return passwordHash.isPresent()
        && this.passwordEncoder.matches(currentPassword, passwordHash.get());
  }
}
