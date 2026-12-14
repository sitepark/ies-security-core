package com.sitepark.ies.security.core.usecase.password;

import com.sitepark.ies.security.core.domain.value.PasswordRules;
import com.sitepark.ies.security.core.port.PasswordRulesProvider;
import jakarta.inject.Inject;

/**
 * Returns the password rules of the installation. They are public: login, recovery and registration
 * forms show them before anybody is logged in, and they reveal nothing about a user.
 */
public class GetPasswordRulesUseCase {

  private final PasswordRulesProvider rulesProvider;

  @Inject
  protected GetPasswordRulesUseCase(PasswordRulesProvider rulesProvider) {
    this.rulesProvider = rulesProvider;
  }

  public PasswordRules getPasswordRules() {
    return this.rulesProvider.get();
  }
}
