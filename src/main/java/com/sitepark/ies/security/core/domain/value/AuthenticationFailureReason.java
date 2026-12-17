package com.sitepark.ies.security.core.domain.value;

/**
 * Why a login failed, given as data so that clients can tell the cases apart. The reasons that
 * follow a confirmed user ({@link #SECOND_FACTOR_REQUIRED}, {@link #PASSKEY_REQUIRED}, {@link
 * #MAX_CONCURRENT_USERS_REACHED}) reveal nothing to someone guessing credentials; the others
 * concern the login process or the passkey ceremony and name no user.
 */
public enum AuthenticationFailureReason {
  /** The deadline for setting up a second factor has expired. */
  SECOND_FACTOR_REQUIRED,
  /** The deadline for switching to a passkey has expired; the password no longer works. */
  PASSKEY_REQUIRED,
  /** The login process does not exist (any more) or has expired; the login must start again. */
  AUTH_PROCESS_EXPIRED,
  /** The credentials were correct but the maximum number of concurrent users is reached. */
  MAX_CONCURRENT_USERS_REACHED,
  /** The passkey was not accepted: unknown or foreign credential or invalid assertion. */
  PASSKEY_REJECTED,
  /** The passkey challenge is missing or has expired; the passkey login must start again. */
  PASSKEY_CHALLENGE_EXPIRED,
  /** The passkey response could not be read, e.g. malformed credential JSON. */
  PASSKEY_INVALID_REQUEST,
  /** The installation has switched off the factor used for the login. */
  AUTH_FACTOR_NOT_ALLOWED,
  /**
   * Too many wrong e-mail codes: the code is refused, the right one too, until it expires 15 minutes
   * after it was sent. A new login before that sends no new code. The login process has ended.
   */
  EMAIL_CODE_LOCKED,
  /** The e-mail code has expired; a new login sends a new code. The login process has ended. */
  EMAIL_CODE_EXPIRED
}
