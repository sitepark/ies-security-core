package com.sitepark.ies.security.core.domain.value;

/**
 * A rule a new password breaks. The required numbers are not part of the violation; clients read
 * them from {@link PasswordRules}.
 */
public enum PasswordRuleViolation {
  /** Fewer characters than {@link PasswordRules#minLength()}. */
  TOO_SHORT,
  /** Fewer upper case letters than {@link PasswordRules#minUppercase()}. */
  TOO_FEW_UPPERCASE,
  /** Fewer lower case letters than {@link PasswordRules#minLowercase()}. */
  TOO_FEW_LOWERCASE,
  /** Fewer digits than {@link PasswordRules#minDigits()}. */
  TOO_FEW_DIGITS,
  /** Fewer characters that are neither a letter nor a digit than {@link PasswordRules#minSpecial()}. */
  TOO_FEW_SPECIAL,
  /** Does not match {@link PasswordRules#pattern()}; {@link PasswordRules#patternText()} says why. */
  PATTERN_MISMATCH,
  /** Equals the login, ignoring case. */
  EQUALS_LOGIN,
  /** Equals the current password, when users change their own password. */
  EQUALS_CURRENT_PASSWORD
}
