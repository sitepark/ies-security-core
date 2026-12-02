package com.sitepark.ies.security.core.domain.exception;

import com.sitepark.ies.sharedkernel.domain.DomainException;
import java.io.Serial;

/** Thrown when a session cannot be created because the maximum number of concurrent users is reached. */
public class UserLimitReachedException extends DomainException {

  @Serial private static final long serialVersionUID = 1L;

  public UserLimitReachedException(String msg) {
    super(msg);
  }

  public UserLimitReachedException(String msg, Throwable cause) {
    super(msg, cause);
  }
}
