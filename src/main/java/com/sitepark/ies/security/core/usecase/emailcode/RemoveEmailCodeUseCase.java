package com.sitepark.ies.security.core.usecase.emailcode;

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

/** Removes the e-mail code as second factor; possible even if the installation switched it off. */
public class RemoveEmailCodeUseCase {

  private final AccessControl accessControl;
  private final VaultProvider vaultProvider;
  private final SecurityChangeReporter changeReporter;

  @Inject
  protected RemoveEmailCodeUseCase(
      AccessControl accessControl,
      VaultProvider vaultProvider,
      SecurityChangeReporter changeReporter) {
    this.accessControl = accessControl;
    this.vaultProvider = vaultProvider;
    this.changeReporter = changeReporter;
  }

  /**
   * As {@link #removeEmailCode(String, EmailMessageThemeIdentifier)}, the e-mail that tells the
   * user about the change in the default theme of its category.
   */
  public void removeEmailCode(String userId) {
    this.removeEmailCode(userId, null);
  }

  public void removeEmailCode(String userId, @Nullable EmailMessageThemeIdentifier theme) {
    if (!this.accessControl.isEmailCodeManageable(userId)) {
      throw new AccessDeniedException(
          "Removing the e-mail code is not allowed for user: " + userId);
    }
    Vault vault = this.vaultProvider.getUserVault(userId);
    boolean active = vault.hasSecret(VaultEntryNames.EMAIL_CODE_ADDRESS);
    vault.deleteSecret(VaultEntryNames.EMAIL_CODE_ADDRESS);
    if (active) {
      this.changeReporter.report(SecurityChangeType.EMAIL_CODE_REMOVED, userId, null, theme);
    }
  }
}
