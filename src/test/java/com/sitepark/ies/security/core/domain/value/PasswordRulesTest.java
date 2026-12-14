package com.sitepark.ies.security.core.domain.value;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.time.Instant;
import org.junit.jupiter.api.Test;

class PasswordRulesTest {

  private static final Instant NOW = Instant.parse("2026-12-14T10:00:00Z");

  private static final PasswordRules ALL_CLASSES = new PasswordRules(8, 2, 2, 2, 2, null, null);

  @Test
  void testDefaultAcceptsFifteenCharacters() {
    assertThat(PasswordRules.DEFAULT.findViolations("abcdefghijklmno", "peterpan"))
        .as("by default, any password of 15 characters is accepted")
        .isEmpty();
  }

  @Test
  void testDefaultRejectsFourteenCharacters() {
    assertThat(PasswordRules.DEFAULT.findViolations("abcdefghijklmn", "peterpan"))
        .as("by default, a password must have at least 15 characters")
        .containsExactly(PasswordRuleViolation.TOO_SHORT);
  }

  @Test
  void testDefaultMinLengthWithoutMinimumPolicy() {
    assertThat(PasswordRules.defaultMinLength(AuthenticationPolicy.NONE, NOW))
        .as("without a second factor the password alone protects the account")
        .isEqualTo(15);
  }

  @Test
  void testDefaultMinLengthWithEnforcedSecondFactor() {
    AuthenticationPolicy policy =
        new AuthenticationPolicy(AuthenticationPolicyLevel.SECOND_FACTOR, null);
    assertThat(PasswordRules.defaultMinLength(policy, NOW))
        .as("with an enforced second factor 8 characters are enough")
        .isEqualTo(8);
  }

  @Test
  void testDefaultMinLengthWithEnforcedPasskey() {
    AuthenticationPolicy policy = new AuthenticationPolicy(AuthenticationPolicyLevel.PASSKEY, null);
    assertThat(PasswordRules.defaultMinLength(policy, NOW)).isEqualTo(8);
  }

  @Test
  void testDefaultMinLengthBeforeDeadline() {
    AuthenticationPolicy policy =
        new AuthenticationPolicy(AuthenticationPolicyLevel.SECOND_FACTOR, NOW.plusSeconds(60));
    assertThat(PasswordRules.defaultMinLength(policy, NOW))
        .as("before the deadline the password may still be the only factor")
        .isEqualTo(15);
  }

  @Test
  void testDefaultMinLengthAfterDeadline() {
    AuthenticationPolicy policy =
        new AuthenticationPolicy(AuthenticationPolicyLevel.SECOND_FACTOR, NOW.minusSeconds(60));
    assertThat(PasswordRules.defaultMinLength(policy, NOW)).isEqualTo(8);
  }

  @Test
  void testWithMinLengthKeepsOtherRules() {
    assertThat(ALL_CLASSES.withMinLength(20))
        .isEqualTo(new PasswordRules(20, 2, 2, 2, 2, null, null));
  }

  @Test
  void testDefaultRejectsLoginIgnoringCase() {
    assertThat(PasswordRules.DEFAULT.findViolations("PeterPanNeverland", "peterpanneverland"))
        .as("the password must not equal the login, ignoring case")
        .containsExactly(PasswordRuleViolation.EQUALS_LOGIN);
  }

  @Test
  void testLengthCountsCodePoints() {
    assertThat(new PasswordRules(4, 0, 0, 0, 0, null, null).findViolations("a😀b", "login"))
        .as("an emoji is one character, so three characters are too short for four")
        .containsExactly(PasswordRuleViolation.TOO_SHORT);
  }

  @Test
  void testAcceptsPasswordWithAllClasses() {
    assertThat(ALL_CLASSES.findViolations("ABcd12?-", "login"))
        .as("two characters of each class meet the rules")
        .isEmpty();
  }

  @Test
  void testRejectsTooFewUppercase() {
    assertThat(ALL_CLASSES.findViolations("Abcd12?-x", "login"))
        .containsExactly(PasswordRuleViolation.TOO_FEW_UPPERCASE);
  }

  @Test
  void testRejectsTooFewLowercase() {
    assertThat(ALL_CLASSES.findViolations("ABCd12?-X", "login"))
        .containsExactly(PasswordRuleViolation.TOO_FEW_LOWERCASE);
  }

  @Test
  void testRejectsTooFewDigits() {
    assertThat(ALL_CLASSES.findViolations("ABcd1x?-", "login"))
        .containsExactly(PasswordRuleViolation.TOO_FEW_DIGITS);
  }

  @Test
  void testRejectsTooFewSpecial() {
    assertThat(ALL_CLASSES.findViolations("ABcd12?x", "login"))
        .containsExactly(PasswordRuleViolation.TOO_FEW_SPECIAL);
  }

  @Test
  void testAnyNonLetterNonDigitIsSpecial() {
    assertThat(new PasswordRules(0, 0, 0, 0, 3, null, null).findViolations("a? ~", "login"))
        .as("question mark, space and tilde all count as special characters")
        .isEmpty();
  }

  @Test
  void testUmlautsAreLetters() {
    assertThat(new PasswordRules(0, 1, 1, 0, 0, null, null).findViolations("Ää", "login"))
        .as("umlauts count as upper and lower case letters, not as special characters")
        .isEmpty();
  }

  @Test
  void testReturnsAllViolationsInOrder() {
    assertThat(ALL_CLASSES.findViolations("login", "login"))
        .as("a password that breaks several rules returns all of them")
        .containsExactly(
            PasswordRuleViolation.TOO_SHORT,
            PasswordRuleViolation.TOO_FEW_UPPERCASE,
            PasswordRuleViolation.TOO_FEW_DIGITS,
            PasswordRuleViolation.TOO_FEW_SPECIAL,
            PasswordRuleViolation.EQUALS_LOGIN);
  }

  @Test
  void testPatternMustMatchWholePassword() {
    PasswordRules rules = new PasswordRules(0, 0, 0, 0, 0, "[a-z]+", "only lower case");
    assertThat(rules.findViolations("abc1", "login"))
        .as("the legacy pattern must match the whole password, like String.matches")
        .containsExactly(PasswordRuleViolation.PATTERN_MISMATCH);
  }

  @Test
  void testPatternAcceptsMatchingPassword() {
    PasswordRules rules = new PasswordRules(0, 0, 0, 0, 0, "[a-z]+", null);
    assertThat(rules.findViolations("abc", "login")).isEmpty();
  }

  @Test
  void testRejectsNegativeMinimum() {
    assertThatThrownBy(() -> new PasswordRules(-1, 0, 0, 0, 0, null, null))
        .isInstanceOf(IllegalArgumentException.class);
  }

  @Test
  void testRejectsInvalidPattern() {
    assertThatThrownBy(() -> new PasswordRules(8, 0, 0, 0, 0, "[a-", null))
        .isInstanceOf(IllegalArgumentException.class);
  }
}
