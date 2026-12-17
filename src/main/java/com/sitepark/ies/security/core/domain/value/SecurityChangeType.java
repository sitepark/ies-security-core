package com.sitepark.ies.security.core.domain.value;

/** What changed in the login credentials or security settings of a user. */
public enum SecurityChangeType {
  /**
   * The password was replaced by the user or an administrator. A recovery is not reported: it sends
   * its own confirmation e-mail.
   */
  PASSWORD_CHANGED,
  /** A passkey was added. */
  PASSKEY_ADDED,
  /** A passkey was removed. */
  PASSKEY_REMOVED,
  /** A TOTP app was set up; it replaces an e-mail code. */
  TOTP_SET_UP,
  /** The TOTP app was removed. */
  TOTP_REMOVED,
  /** The e-mail code was set up; it replaces a TOTP app. */
  EMAIL_CODE_SET_UP,
  /** The e-mail code was removed. */
  EMAIL_CODE_REMOVED,
  /** The authentication policy of the user (required level, deadline) was changed. */
  POLICY_CHANGED,
  /** An access token was created that authenticates as the user. */
  TOKEN_CREATED
}
