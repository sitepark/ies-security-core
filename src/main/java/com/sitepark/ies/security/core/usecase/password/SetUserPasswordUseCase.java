package com.sitepark.ies.security.core.usecase.password;

import com.sitepark.ies.security.core.domain.service.AccessControl;
import com.sitepark.ies.security.core.domain.service.SetPasswordService;
import com.sitepark.ies.security.core.domain.value.PasswordRuleViolation;
import com.sitepark.ies.sharedkernel.security.AccessDeniedException;
import jakarta.inject.Inject;
import java.util.List;

public class SetUserPasswordUseCase {

  private final SetPasswordService setPasswordService;

  private final AccessControl accessControl;

  @Inject
  protected SetUserPasswordUseCase(
      SetPasswordService setPasswordService, AccessControl accessControl) {
    this.setPasswordService = setPasswordService;
    this.accessControl = accessControl;
  }

  /**
   * Sets the password of a user if it follows the password rules.
   *
   * @throws AccessDeniedException if the caller may not set this user's password
   */
  public SetUserPasswordResult setUserPassword(SetUserPasswordRequest request) {

    if (!this.accessControl.isSetPasswordAllowed(request.userId())) {
      throw new AccessDeniedException(
          "Not allowed to set newPassword for user " + request.userId());
    }

    List<PasswordRuleViolation> violations =
        this.setPasswordService.setPassword(request.userId(), request.newPassword());
    if (!violations.isEmpty()) {
      return new SetUserPasswordResult.NewPasswordRejected(violations);
    }
    return new SetUserPasswordResult.Changed();
  }
}
