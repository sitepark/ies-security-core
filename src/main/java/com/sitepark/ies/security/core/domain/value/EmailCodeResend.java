package com.sitepark.ies.security.core.domain.value;

/** The outcome of sending the e-mail code of a login again. */
public enum EmailCodeResend {
  /** The code of the login's challenge was sent again. */
  SENT,
  /** Nothing was sent: the code was sent less than the cooldown ago. */
  TOO_SOON,
  /**
   * Nothing was sent: too many wrong codes, the challenge refuses every code until it expires.
   */
  LOCKED,
  /**
   * Nothing was sent: the challenge of the login has expired or no longer exists, or the user no
   * longer has an address for the e-mail code; a new login sends a new code.
   */
  EXPIRED
}
