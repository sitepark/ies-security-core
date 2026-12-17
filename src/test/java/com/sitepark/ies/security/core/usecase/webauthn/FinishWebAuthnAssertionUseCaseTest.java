package com.sitepark.ies.security.core.usecase.webauthn;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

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
import java.util.Optional;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.mockito.Mockito;

class FinishWebAuthnAssertionUseCaseTest {

  private UserService userService;
  private WebAuthnProvider webAuthnProvider;
  private AuthenticationPolicyService policyService;
  private FinishWebAuthnAssertionUseCase useCase;

  @BeforeEach
  void setUp() {
    this.userService = mock();
    this.webAuthnProvider = mock();
    this.policyService = mock();
    when(this.policyService.isFactorAllowed(AuthFactorType.PASSKEY)).thenReturn(true);
    this.useCase =
        new FinishWebAuthnAssertionUseCase(userService, webAuthnProvider, this.policyService);
  }

  @Test
  void testUserNotFound() {

    WebAuthnAssertionFinishResult authnResult =
        new WebAuthnAssertionFinishResult(true, true, "Test App", "testUser");

    when(this.webAuthnProvider.finishAssertion(any(), any())).thenReturn(authnResult);
    when(this.userService.findByUsername(Mockito.anyString())).thenReturn(Optional.empty());

    AuthenticationResult result =
        this.useCase.finishWebAuthnAssertion("publicKeyCredentialJson", "Mozilla/5.0");

    assertEquals(AuthenticationResult.failure(), result, "Expected failure when user not found");
  }

  @Test
  void testSuccessfulAssertion() {

    WebAuthnAssertionFinishResult authnResult =
        new WebAuthnAssertionFinishResult(true, true, "Test App", "testUser");

    when(this.webAuthnProvider.finishAssertion(any(), any())).thenReturn(authnResult);
    User user = User.builder().id("123").username("peterpan").lastName("Pan").build();
    when(this.userService.findByUsername(Mockito.anyString())).thenReturn(Optional.of(user));

    AuthenticationResult result =
        this.useCase.finishWebAuthnAssertion("publicKeyCredentialJson", "Mozilla/5.0");

    AuthenticationResult expected = AuthenticationResult.success(user, "Test App");

    assertEquals(expected, result, "Expected successful authentication result");
  }

  @Test
  void testUserAgentPassedToProvider() {

    WebAuthnAssertionFinishResult authnResult =
        new WebAuthnAssertionFinishResult(true, true, "Test App", "testUser");

    when(this.webAuthnProvider.finishAssertion(any(), any())).thenReturn(authnResult);
    User user = User.builder().id("123").username("peterpan").lastName("Pan").build();
    when(this.userService.findByUsername(Mockito.anyString())).thenReturn(Optional.of(user));

    this.useCase.finishWebAuthnAssertion("publicKeyCredentialJson", "Mozilla/5.0");

    verify(this.webAuthnProvider).finishAssertion("publicKeyCredentialJson", "Mozilla/5.0");
  }

  @Test
  void testFailedAssertion() {

    WebAuthnAssertionFinishResult authnResult =
        new WebAuthnAssertionFinishResult(false, false, "Test App", "testUser");

    when(this.webAuthnProvider.finishAssertion(any(), any())).thenReturn(authnResult);
    User user = User.builder().id("123").username("peterpan").lastName("Pan").build();
    when(this.userService.findByUsername(Mockito.anyString())).thenReturn(Optional.of(user));

    AuthenticationResult result =
        this.useCase.finishWebAuthnAssertion("publicKeyCredentialJson", "Mozilla/5.0");

    assertEquals(AuthenticationResult.failure(), result, "Expected failure on assertion");
  }

  @Test
  void testFactorNotAllowed() {
    when(this.policyService.isFactorAllowed(AuthFactorType.PASSKEY)).thenReturn(false);

    assertEquals(
        AuthenticationResult.failure(AuthenticationFailureReason.AUTH_FACTOR_NOT_ALLOWED),
        this.useCase.finishWebAuthnAssertion("json", "Mozilla/5.0"),
        "a switched off factor must be reported as data");
  }

  @Test
  void testChallengeExpired() {
    when(this.webAuthnProvider.finishAssertion(any(), any()))
        .thenThrow(new WebAuthnChallengeExpiredException("expired"));

    assertEquals(
        AuthenticationResult.failure(AuthenticationFailureReason.PASSKEY_CHALLENGE_EXPIRED),
        this.useCase.finishWebAuthnAssertion("json", "Mozilla/5.0"),
        "an expired challenge must be reported as data");
  }

  @Test
  void testAssertionRejected() {
    when(this.webAuthnProvider.finishAssertion(any(), any()))
        .thenThrow(new WebAuthnVerificationFailedException("rejected"));

    assertEquals(
        AuthenticationResult.failure(AuthenticationFailureReason.PASSKEY_REJECTED),
        this.useCase.finishWebAuthnAssertion("json", "Mozilla/5.0"),
        "a rejected assertion must be reported as data");
  }

  @Test
  void testInvalidRequest() {
    when(this.webAuthnProvider.finishAssertion(any(), any()))
        .thenThrow(new WebAuthnInvalidRequestException("unreadable"));

    assertEquals(
        AuthenticationResult.failure(AuthenticationFailureReason.PASSKEY_INVALID_REQUEST),
        this.useCase.finishWebAuthnAssertion("json", "Mozilla/5.0"),
        "an unreadable passkey response must be reported as data");
  }
}
