package com.sitepark.ies.security.core.port;

import java.time.Instant;
import org.jspecify.annotations.Nullable;

public interface AuthenticationAttemptLimiter {

  boolean accept(String username);

  /**
   * Returns the end of the user's current block, or {@code null} if the user is not blocked. A block
   * can end between {@link #accept(String)} and this call.
   */
  @Nullable Instant getBlockedUntil(String username);

  int getMaxAttempts();

  int getAttemptCount(String username);

  void onSuccessfulLogin(String username);

  void onFailedLogin(String username);
}
