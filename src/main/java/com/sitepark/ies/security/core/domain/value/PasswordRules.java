package com.sitepark.ies.security.core.domain.value;

import java.time.Instant;
import java.util.EnumSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;
import java.util.regex.Pattern;
import org.jspecify.annotations.Nullable;

/**
 * The rules a new password must follow, configured per installation. They apply whenever a password
 * is set; existing passwords are not checked.
 *
 * <p>Without settings a password needs at least {@value #DEFAULT_MIN_LENGTH} characters, or
 * {@value #DEFAULT_MIN_LENGTH_WITH_SECOND_FACTOR} once a second factor is enforced for every user
 * (see {@link #defaultMinLength}); this follows NIST SP 800-63B-4, which also advises against
 * composition rules.
 *
 * <p>Each {@code min*} value is a minimum count, {@code 0} means the character class is not
 * required. A special character is any character that is neither a letter nor a digit. Two rules
 * always apply: the password must not equal the login, and, when users change their own password,
 * not the current one.
 *
 * @param pattern a regular expression the whole password must match, from the legacy setting {@code
 *     password.regexp}; {@code null} if not set
 * @param patternText the message that explains {@code pattern} to the user, from {@code
 *     password.regexp.text}; may be {@code null}
 */
public record PasswordRules(
    int minLength,
    int minUppercase,
    int minLowercase,
    int minDigits,
    int minSpecial,
    @Nullable String pattern,
    @Nullable String patternText) {

  /**
   * The default minimum length when the password alone protects an account, as NIST SP 800-63B-4
   * recommends for single-factor passwords.
   */
  public static final int DEFAULT_MIN_LENGTH = 15;

  /**
   * The default minimum length when every user must use a second factor or a passkey, as NIST SP
   * 800-63B-4 recommends for passwords that are part of multi-factor authentication.
   */
  public static final int DEFAULT_MIN_LENGTH_WITH_SECOND_FACTOR = 8;

  /** The rules without settings: at least 15 characters, no character class required. */
  public static final PasswordRules DEFAULT =
      new PasswordRules(DEFAULT_MIN_LENGTH, 0, 0, 0, 0, null, null);

  /**
   * Returns the default minimum length under the minimum policy of the installation: {@value
   * #DEFAULT_MIN_LENGTH_WITH_SECOND_FACTOR} once a second factor or a passkey is enforced for every
   * user, else {@value #DEFAULT_MIN_LENGTH}. Until the policy's deadline the password may still be
   * the only factor, so the longer minimum applies.
   */
  public static int defaultMinLength(AuthenticationPolicy minimumPolicy, Instant now) {
    return minimumPolicy.isEnforced(now)
        ? DEFAULT_MIN_LENGTH_WITH_SECOND_FACTOR
        : DEFAULT_MIN_LENGTH;
  }

  /** Returns these rules with another minimum length. */
  public PasswordRules withMinLength(int minLength) {
    return new PasswordRules(
        minLength,
        this.minUppercase,
        this.minLowercase,
        this.minDigits,
        this.minSpecial,
        this.pattern,
        this.patternText);
  }

  /**
   * @throws IllegalArgumentException if a minimum is negative or the pattern is no valid regular
   *     expression
   */
  public PasswordRules {
    requireNotNegative(minLength, "minLength");
    requireNotNegative(minUppercase, "minUppercase");
    requireNotNegative(minLowercase, "minLowercase");
    requireNotNegative(minDigits, "minDigits");
    requireNotNegative(minSpecial, "minSpecial");
    if (pattern != null) {
      Pattern.compile(pattern);
    }
  }

  /**
   * Returns every rule the password breaks, in the order of {@link PasswordRuleViolation}, or an
   * empty list if it follows all of them.
   */
  public List<PasswordRuleViolation> findViolations(String password, String login) {
    Set<PasswordRuleViolation> violations = EnumSet.noneOf(PasswordRuleViolation.class);

    if (password.codePointCount(0, password.length()) < this.minLength) {
      violations.add(PasswordRuleViolation.TOO_SHORT);
    }
    if (count(password, Character::isUpperCase) < this.minUppercase) {
      violations.add(PasswordRuleViolation.TOO_FEW_UPPERCASE);
    }
    if (count(password, Character::isLowerCase) < this.minLowercase) {
      violations.add(PasswordRuleViolation.TOO_FEW_LOWERCASE);
    }
    if (count(password, Character::isDigit) < this.minDigits) {
      violations.add(PasswordRuleViolation.TOO_FEW_DIGITS);
    }
    if (count(password, PasswordRules::isSpecial) < this.minSpecial) {
      violations.add(PasswordRuleViolation.TOO_FEW_SPECIAL);
    }
    if (this.pattern != null && !password.matches(this.pattern)) {
      violations.add(PasswordRuleViolation.PATTERN_MISMATCH);
    }
    if (password.toLowerCase(Locale.ROOT).equals(login.toLowerCase(Locale.ROOT))) {
      violations.add(PasswordRuleViolation.EQUALS_LOGIN);
    }

    return List.copyOf(violations);
  }

  private static long count(String password, CodePointTest test) {
    return password.codePoints().filter(test::matches).count();
  }

  private static boolean isSpecial(int codePoint) {
    return !Character.isLetter(codePoint) && !Character.isDigit(codePoint);
  }

  private static void requireNotNegative(int value, String name) {
    if (value < 0) {
      throw new IllegalArgumentException(name + " cannot be negative: " + value);
    }
  }

  @FunctionalInterface
  private interface CodePointTest {
    boolean matches(int codePoint);
  }
}
