package com.sitepark.ies.security.core.usecase.password;

import com.sitepark.ies.security.core.domain.service.AccessControl;
import com.sitepark.ies.security.core.domain.service.SecurityChangeReporter;
import com.sitepark.ies.security.core.domain.service.SetPasswordService;
import com.sitepark.ies.security.core.domain.value.PasswordRuleViolation;
import com.sitepark.ies.security.core.domain.value.SecurityChangeType;
import com.sitepark.ies.sharedkernel.security.AccessDeniedException;
import jakarta.inject.Inject;
import java.util.List;

public class SetUserPasswordUseCase {

  private final SetPasswordService setPasswordService;

  private final AccessControl accessControl;

  private final SecurityChangeReporter changeReporter;

  @Inject
  protected SetUserPasswordUseCase(
      SetPasswordService setPasswordService,
      AccessControl accessControl,
      SecurityChangeReporter changeReporter) {
    this.setPasswordService = setPasswordService;
    this.accessControl = accessControl;
    this.changeReporter = changeReporter;
  }

  /**
   * Sets the password of a user if it follows the password rules. Only a caller with full access
   * may do this, also for the own user, who changes the own password with {@link
   * ChangeOwnPasswordUseCase}.
   *
   * @throws AccessDeniedException if the caller has no full access
   */
  public SetUserPasswordResult setUserPassword(SetUserPasswordRequest request) {

    if (!this.accessControl.isSetPasswordAllowed()) {
      throw new AccessDeniedException(
          "Not allowed to set newPassword for user " + request.userId());
    }

    List<PasswordRuleViolation> violations =
        this.setPasswordService.setPassword(request.userId(), request.newPassword());
    if (!violations.isEmpty()) {
      return new SetUserPasswordResult.NewPasswordRejected(violations);
    }
    this.changeReporter.report(SecurityChangeType.PASSWORD_CHANGED, request.userId(), null);
    return new SetUserPasswordResult.Changed();
  }
}
