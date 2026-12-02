package com.sitepark.ies.security.core.port;

import com.sitepark.ies.security.core.domain.entity.Session;
import com.sitepark.ies.sharedkernel.security.UserAuthentication;

public interface SessionRegistry {

  /**
   * Creates a session for the authenticated user.
   *
   * @throws com.sitepark.ies.security.core.domain.exception.UserLimitReachedException if the
   *     maximum number of concurrent users is reached
   */
  Session create(UserAuthentication authentication, String purpose);

  Session getSession(String sessionId);

  void close(String sessionId);

  void touch(String sessionId);
}
