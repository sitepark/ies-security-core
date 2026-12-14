package com.sitepark.ies.security.core.usecase.password;

import static org.assertj.core.api.Assertions.assertThat;

import com.sitepark.ies.security.core.domain.value.PasswordRules;
import org.junit.jupiter.api.Test;

class GetPasswordRulesUseCaseTest {

  @Test
  void testReturnsRulesOfProvider() {
    PasswordRules rules = new PasswordRules(12, 1, 1, 1, 1, null, null);
    assertThat(new GetPasswordRulesUseCase(() -> rules).getPasswordRules()).isEqualTo(rules);
  }
}
