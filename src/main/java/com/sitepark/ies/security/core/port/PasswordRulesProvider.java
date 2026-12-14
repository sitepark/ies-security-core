package com.sitepark.ies.security.core.port;

import com.sitepark.ies.security.core.domain.value.PasswordRules;

/** Provides the password rules of the installation. */
@FunctionalInterface
public interface PasswordRulesProvider {

  PasswordRules get();
}
