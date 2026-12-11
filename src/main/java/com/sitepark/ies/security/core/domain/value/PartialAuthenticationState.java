package com.sitepark.ies.security.core.domain.value;

import com.sitepark.ies.sharedkernel.email.EmailMessageThemeIdentifier;
import com.sitepark.ies.sharedkernel.security.AuthMethod;
import com.sitepark.ies.sharedkernel.security.User;
import java.time.Instant;
import java.util.List;
import org.jspecify.annotations.Nullable;

/**
 * A login that waits for a second factor.
 *
 * @param emailCodeChallengeId the code verification challenge whose code was sent by e-mail, if
 *     the login waits for an e-mail code
 * @param emailTheme the theme the login asked for, for the e-mails the login process sends, e.g.
 *     the login code and sending it again; {@code null} for the one the installation configures
 */
public record PartialAuthenticationState(
    User user,
    AuthMethod method,
    List<AuthenticationRequirement> requirements,
    Instant createdAt,
    String purpose,
    @Nullable String emailCodeChallengeId,
    @Nullable EmailMessageThemeIdentifier emailTheme) {

  private static final List<AuthenticationRequirement> EMPTY_REQUIREMENTS = List.of();

  public PartialAuthenticationState {
    requirements =
        requirements != null
            ? List.copyOf(requirements) // Immutable defensive copy
            : EMPTY_REQUIREMENTS;
  }

  public PartialAuthenticationState(
      User user,
      AuthMethod method,
      List<AuthenticationRequirement> requirements,
      Instant createdAt,
      String purpose) {
    this(user, method, requirements, createdAt, purpose, null, null);
  }

  public PartialAuthenticationState(
      User user,
      AuthMethod method,
      List<AuthenticationRequirement> requirements,
      Instant createdAt,
      String purpose,
      @Nullable String emailCodeChallengeId) {
    this(user, method, requirements, createdAt, purpose, emailCodeChallengeId, null);
  }
}
