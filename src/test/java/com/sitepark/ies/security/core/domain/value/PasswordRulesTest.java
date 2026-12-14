package com.sitepark.ies.security.core.domain.value;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import org.junit.jupiter.api.Test;

class PasswordRulesTest {

  private static final PasswordRules ALL_CLASSES = new PasswordRules(8, 2, 2, 2, 2, null, null);

  @Test
  void testDefaultAcceptsEightCharacters() {
    assertThat(PasswordRules.DEFAULT.findViolations("abcdefgh", "peterpan"))
        .as("by default, any password of 8 characters is accepted")
        .isEmpty();
  }

  @Test
  void testDefaultRejectsSevenCharacters() {
    assertThat(PasswordRules.DEFAULT.findViolations("abcdefg", "peterpan"))
        .as("by default, a password must have at least 8 characters")
        .containsExactly(PasswordRuleViolation.TOO_SHORT);
  }

  @Test
  void testDefaultRejectsLoginIgnoringCase() {
    assertThat(PasswordRules.DEFAULT.findViolations("PeterPan", "peterpan"))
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
