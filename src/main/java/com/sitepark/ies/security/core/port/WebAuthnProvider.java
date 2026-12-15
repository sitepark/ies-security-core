package com.sitepark.ies.security.core.port;

import com.sitepark.ies.security.core.domain.entity.WebAuthnRegisteredCredential;
import com.sitepark.ies.security.core.domain.exception.WebAuthnChallengeExpiredException;
import com.sitepark.ies.security.core.domain.exception.WebAuthnException;
import com.sitepark.ies.security.core.domain.exception.WebAuthnInvalidRequestException;
import com.sitepark.ies.security.core.domain.exception.WebAuthnVerificationFailedException;
import com.sitepark.ies.security.core.domain.value.WebAuthnAssertionFinishResult;
import com.sitepark.ies.security.core.domain.value.WebAuthnRegistrationFinishResult;
import com.sitepark.ies.sharedkernel.security.User;
import java.net.URI;
import java.util.List;
import org.jspecify.annotations.Nullable;

public interface WebAuthnProvider {
  /**
   * Starts a registration.
   *
   * @throws WebAuthnException on internal failures
   */
  String startRegistration(
      User user, URI origin, String applicationName, @Nullable String passkeyName);

  /**
   * Finishes a registration.
   *
   * @return the registered passkey with its id and the user it belongs to
   * @throws WebAuthnInvalidRequestException if the credential JSON cannot be parsed
   * @throws WebAuthnChallengeExpiredException if the challenge is missing or expired
   * @throws WebAuthnVerificationFailedException if the verification of the registration failed
   */
  WebAuthnRegistrationFinishResult finishRegistration(String publicKeyCredentialJson);

  /**
   * Starts an assertion.
   *
   * @throws WebAuthnException on internal failures
   */
  String startAssertion(URI origin, String applicationName);

  /**
   * Finishes an assertion. If it succeeds, the new signature count and the use (time and user
   * agent) of the passkey are stored.
   *
   * @param userAgent the user agent of the request, {@code null} if it has none
   * @return the result; an unsuccessful verification may be reported as a result with success=false
   * @throws WebAuthnInvalidRequestException if the assertion JSON cannot be parsed
   * @throws WebAuthnChallengeExpiredException if the challenge is missing or expired
   * @throws WebAuthnVerificationFailedException if the verification of the assertion failed
   */
  WebAuthnAssertionFinishResult finishAssertion(
      String publicKeyCredentialJson, @Nullable String userAgent);

  List<WebAuthnRegisteredCredential> findRegisteredCredentialByUserId(String userId);

  void removeRegisteredCredential(String id);

  /** Sets the name of a passkey; {@code null} removes it. */
  void renameRegisteredCredential(String id, @Nullable String name);

  String getUserIdById(String id);
}
