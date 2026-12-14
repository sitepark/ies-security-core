package com.sitepark.ies.security.core.domain.service;

import com.sitepark.ies.security.core.domain.value.PasswordRuleViolation;
import com.sitepark.ies.security.core.port.PasswordRulesProvider;
import com.sitepark.ies.security.core.port.UserService;
import com.sitepark.ies.sharedkernel.security.PasswordEncoder;
import com.sitepark.ies.sharedkernel.security.User;
import jakarta.inject.Inject;
import java.util.List;

/** Sets a user's password, but only one that follows the password rules of the installation. */
public class SetPasswordService {
  private final UserService userService;

  private final PasswordEncoder passwordEncoder;

  private final PasswordRulesProvider rulesProvider;

  @Inject
  SetPasswordService(
      UserService userService,
      PasswordEncoder passwordEncoder,
      PasswordRulesProvider rulesProvider) {
    this.userService = userService;
    this.passwordEncoder = passwordEncoder;
    this.rulesProvider = rulesProvider;
  }

  /** Returns every password rule the new password breaks, or an empty list. Stores nothing. */
  public List<PasswordRuleViolation> findViolations(User user, String newPassword) {
    return this.rulesProvider.get().findViolations(newPassword, user.username());
  }

  /**
   * Stores the new password if it follows the password rules.
   *
   * @return the rules the new password breaks; empty if the password was stored
   * @throws IllegalArgumentException if there is no user with this id
   */
  public List<PasswordRuleViolation> setPassword(String userId, String newPassword) {
    User user =
        this.userService
            .findById(userId)
            .orElseThrow(
                () -> new IllegalArgumentException("User with id " + userId + " not found"));

    List<PasswordRuleViolation> violations = this.findViolations(user, newPassword);
    if (!violations.isEmpty()) {
      return violations;
    }

    String encodedPassword = this.passwordEncoder.encode(newPassword);
    this.userService.upgradePasswordHash(user.username(), encodedPassword);
    return List.of();
  }
}
