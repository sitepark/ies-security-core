package com.sitepark.ies.security.core.port;

import com.sitepark.ies.sharedkernel.email.EmailMessageThemeIdentifier;
import com.sitepark.ies.sharedkernel.security.CodeVerificationChallenge;
import com.sitepark.ies.sharedkernel.security.User;
import org.jspecify.annotations.Nullable;

/** Sends the code of a challenge to an e-mail address, for the login or to confirm the address. */
@FunctionalInterface
public interface EmailCodeSender {

  /**
   * Sends the code.
   *
   * @param theme the theme of the e-mail the caller asked for, e.g. that of the application the
   *     user logs in to; {@code null} for the theme the installation configures
   */
  void send(
      User user,
      String address,
      CodeVerificationChallenge challenge,
      @Nullable EmailMessageThemeIdentifier theme);
}
