package com.sitepark.ies.security.core.usecase.factor;

import com.sitepark.ies.security.core.domain.service.AccessControl;
import com.sitepark.ies.security.core.domain.value.AuthFactorType;
import com.sitepark.ies.security.core.domain.value.VaultEntryNames;
import com.sitepark.ies.security.core.port.Vault;
import com.sitepark.ies.security.core.port.VaultProvider;
import com.sitepark.ies.sharedkernel.security.AccessDeniedException;
import jakarta.inject.Inject;
import java.util.ArrayList;
import java.util.List;

/**
 * Returns the second factors a user has set up: {@link AuthFactorType#TOTP} once a TOTP secret is
 * confirmed, {@link AuthFactorType#EMAIL_CODE} once an address for the e-mail code is confirmed.
 *
 * <p>A factor counts as set up even if the installation has switched it off. A pending TOTP secret
 * that is not confirmed yet does not count. Passkeys are not listed; they are read with {@code
 * GetWebAuthnRegisteredCredentialsUseCase}.
 */
public class GetAuthFactorsUseCase {

  private final AccessControl accessControl;

  private final VaultProvider vaultProvider;

  @Inject
  protected GetAuthFactorsUseCase(AccessControl accessControl, VaultProvider vaultProvider) {
    this.accessControl = accessControl;
    this.vaultProvider = vaultProvider;
  }

  /** The set-up second factors of the user, in the order of {@link AuthFactorType}. */
  public List<AuthFactorType> getAuthFactors(String userId) {
    if (!this.accessControl.isGetAuthFactorsAllowed(userId)) {
      throw new AccessDeniedException(
          "Reading the second factors is not allowed for user: " + userId);
    }

    Vault vault = this.vaultProvider.getUserVault(userId);
    List<AuthFactorType> factors = new ArrayList<>();
    if (vault.hasSecret(VaultEntryNames.TOTP_SECRET)) {
      factors.add(AuthFactorType.TOTP);
    }
    if (vault.hasSecret(VaultEntryNames.EMAIL_CODE_ADDRESS)) {
      factors.add(AuthFactorType.EMAIL_CODE);
    }
    return List.copyOf(factors);
  }
}
