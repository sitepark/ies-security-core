package com.sitepark.ies.security.core.usecase.emailcode;

import com.sitepark.ies.security.core.domain.service.AccessControl;
import com.sitepark.ies.security.core.domain.service.EmailCodeService;
import com.sitepark.ies.sharedkernel.security.AccessDeniedException;
import jakarta.inject.Inject;
import java.util.Optional;

/**
 * Reads the address the e-mail codes of a user go to: the one confirmed when setting up the e-mail
 * code. It does not follow later changes of the account address. A stored address can be read even
 * if the e-mail code is switched off.
 */
public class GetEmailCodeAddressUseCase {

  private final AccessControl accessControl;
  private final EmailCodeService emailCodeService;

  @Inject
  protected GetEmailCodeAddressUseCase(
      AccessControl accessControl, EmailCodeService emailCodeService) {
    this.accessControl = accessControl;
    this.emailCodeService = emailCodeService;
  }

  /**
   * Returns the address; empty if the e-mail code of the user is not set up.
   *
   * @throws AccessDeniedException if the caller may not manage the e-mail code of the user
   */
  public Optional<String> getEmailCodeAddress(String userId) {
    if (!this.accessControl.isEmailCodeManageable(userId)) {
      throw new AccessDeniedException(
          "Reading the e-mail code address is not allowed for user: " + userId);
    }
    return this.emailCodeService.address(userId);
  }
}
