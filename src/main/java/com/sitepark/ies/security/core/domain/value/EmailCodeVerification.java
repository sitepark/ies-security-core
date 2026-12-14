package com.sitepark.ies.security.core.domain.value;

/** The outcome of checking an e-mail code of a login. */
public enum EmailCodeVerification {
  /** The code is right and belongs to the user. */
  VERIFIED,
  /** The code is wrong; the user may try again. */
  WRONG_CODE,
  /**
   * Too many wrong codes: the challenge refuses every code, the right one too, until it expires.
   */
  LOCKED,
  /** The challenge has expired or no longer exists; a new login sends a new code. */
  EXPIRED
}
