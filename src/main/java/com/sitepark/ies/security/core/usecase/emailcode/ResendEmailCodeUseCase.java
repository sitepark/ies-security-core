package com.sitepark.ies.security.core.usecase.emailcode;

import com.sitepark.ies.security.core.domain.exception.AuthenticationProcessNotFoundException;
import com.sitepark.ies.security.core.domain.exception.EmailCodeNotRequiredException;
import com.sitepark.ies.security.core.domain.service.EmailCodeService;
import com.sitepark.ies.security.core.domain.value.AuthenticationRequirement;
import com.sitepark.ies.security.core.domain.value.EmailCodeResend;
import com.sitepark.ies.security.core.domain.value.PartialAuthenticationState;
import com.sitepark.ies.security.core.port.TotpAuthenticationProcessStore;
import jakarta.inject.Inject;

/**
 * Sends the e-mail code of a login again. Every call counts as an attempt of the login process,
 * which limits the number of calls of one login. The code verification service limits how often the
 * code is sent, also over several logins of the user: within the cooldown nothing is sent.
 */
public class ResendEmailCodeUseCase {

  private final TotpAuthenticationProcessStore authenticationProcessStore;
  private final EmailCodeService emailCodeService;

  @Inject
  protected ResendEmailCodeUseCase(
      TotpAuthenticationProcessStore authenticationProcessStore,
      EmailCodeService emailCodeService) {
    this.authenticationProcessStore = authenticationProcessStore;
    this.emailCodeService = emailCodeService;
  }

  /**
   * Sends the code again. A locked or expired code ends the login process, as when checking a code:
   * no code of its challenge will be accepted any more.
   *
   * @throws AuthenticationProcessNotFoundException if the login process is unknown, expired or
   *     exhausted
   * @throws EmailCodeNotRequiredException if the login does not wait for an e-mail code
   * @throws IllegalStateException if the e-mail could not be sent
   */
  public EmailCodeResend resendEmailCode(String authProcessId) {
    PartialAuthenticationState authState =
        this.authenticationProcessStore
            .retrieve(authProcessId)
            .orElseThrow(AuthenticationProcessNotFoundException::new);
    String challengeId = authState.emailCodeChallengeId();
    if (!authState.requirements().contains(AuthenticationRequirement.EMAIL_CODE_REQUIRED)
        || challengeId == null) {
      throw new EmailCodeNotRequiredException();
    }
    EmailCodeResend resend =
        this.emailCodeService.resend(authState.user(), challengeId, authState.emailTheme());
    if (resend == EmailCodeResend.LOCKED || resend == EmailCodeResend.EXPIRED) {
      this.authenticationProcessStore.remove(authProcessId);
    }
    return resend;
  }
}
