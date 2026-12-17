package com.sitepark.ies.security.core.usecase.totp;

import com.sitepark.ies.security.core.domain.service.AccessControl;
import com.sitepark.ies.security.core.domain.service.SecurityChangeReporter;
import com.sitepark.ies.security.core.domain.value.SecurityChangeType;
import com.sitepark.ies.security.core.domain.value.VaultEntryNames;
import com.sitepark.ies.security.core.port.Vault;
import com.sitepark.ies.security.core.port.VaultProvider;
import com.sitepark.ies.sharedkernel.email.EmailMessageThemeIdentifier;
import com.sitepark.ies.sharedkernel.security.AccessDeniedException;
import jakarta.inject.Inject;
import org.jspecify.annotations.Nullable;

public class RemoveTotpSecretUseCase {

  private final VaultProvider vaultProvider;
  private final AccessControl accessControl;
  private final SecurityChangeReporter changeReporter;

  @Inject
  protected RemoveTotpSecretUseCase(
      VaultProvider vaultProvider,
      AccessControl accessControl,
      SecurityChangeReporter changeReporter) {
    this.vaultProvider = vaultProvider;
    this.accessControl = accessControl;
    this.changeReporter = changeReporter;
  }

  /**
   * As {@link #removeTotpSecret(String, EmailMessageThemeIdentifier)}, the e-mail that tells the
   * user about the change in the default theme of its category.
   */
  public void removeTotpSecret(String userId) {
    this.removeTotpSecret(userId, null);
  }

  public void removeTotpSecret(String userId, @Nullable EmailMessageThemeIdentifier theme) {

    if (!this.accessControl.isGenerateTotpUrlAllowed(userId)) {
      throw new AccessDeniedException("Remove TOTP secret not allowed for user: " + userId);
    }

    Vault vault = this.vaultProvider.getUserVault(userId);
    boolean active = vault.hasSecret(VaultEntryNames.TOTP_SECRET);
    vault.deleteSecret(VaultEntryNames.TOTP_SECRET);
    vault.deleteSecret(VaultEntryNames.TOTP_SECRET_PENDING);

    // an aborted setup (only a pending secret) never protected the account
    if (active) {
      this.changeReporter.report(SecurityChangeType.TOTP_REMOVED, userId, null, theme);
    }
  }
}
