package com.sitepark.ies.security.core.usecase.webauthn;

import com.sitepark.ies.security.core.domain.exception.WebAuthnChallengeExpiredException;
import com.sitepark.ies.security.core.domain.exception.WebAuthnInvalidRequestException;
import com.sitepark.ies.security.core.domain.exception.WebAuthnVerificationFailedException;
import com.sitepark.ies.security.core.domain.service.AuthenticationPolicyService;
import com.sitepark.ies.security.core.domain.value.AuthFactorType;
import com.sitepark.ies.security.core.domain.value.AuthenticationFailureReason;
import com.sitepark.ies.security.core.domain.value.AuthenticationResult;
import com.sitepark.ies.security.core.domain.value.WebAuthnAssertionFinishResult;
import com.sitepark.ies.security.core.port.UserService;
import com.sitepark.ies.security.core.port.WebAuthnProvider;
import com.sitepark.ies.sharedkernel.security.User;
import jakarta.inject.Inject;
import java.util.Optional;
import org.jspecify.annotations.Nullable;

public class FinishWebAuthnAssertionUseCase {

  private final UserService userService;
  private final WebAuthnProvider webAuthnProvider;

  private final AuthenticationPolicyService policyService;

  @Inject
  protected FinishWebAuthnAssertionUseCase(
      UserService userService,
      WebAuthnProvider webAuthnProvider,
      AuthenticationPolicyService policyService) {
    this.policyService = policyService;
    this.userService = userService;
    this.webAuthnProvider = webAuthnProvider;
  }

  /**
   * Finishes the login with a passkey.
   *
   * @param userAgent the user agent of the request, stored as last use of the passkey; {@code
   *     null} if the request has none
   */
  public AuthenticationResult finishWebAuthnAssertion(
      String publicKeyCredentialJson, @Nullable String userAgent) {
    if (!this.policyService.isFactorAllowed(AuthFactorType.PASSKEY)) {
      return AuthenticationResult.failure(AuthenticationFailureReason.AUTH_FACTOR_NOT_ALLOWED);
    }

    WebAuthnAssertionFinishResult result;
    try {
      result = this.webAuthnProvider.finishAssertion(publicKeyCredentialJson, userAgent);
    } catch (WebAuthnChallengeExpiredException e) {
      return AuthenticationResult.failure(AuthenticationFailureReason.PASSKEY_CHALLENGE_EXPIRED);
    } catch (WebAuthnVerificationFailedException e) {
      return AuthenticationResult.failure(AuthenticationFailureReason.PASSKEY_REJECTED);
    } catch (WebAuthnInvalidRequestException e) {
      return AuthenticationResult.failure(AuthenticationFailureReason.PASSKEY_INVALID_REQUEST);
    }

    Optional<User> userOpt = this.userService.findByUsername(result.username());
    if (userOpt.isEmpty()) {
      return AuthenticationResult.failure();
    }

    if (result.success()) {
      return AuthenticationResult.success(userOpt.get(), result.applicationName());
    }

    return AuthenticationResult.failure();
  }
}
