package com.sitepark.ies.security.core.usecase.totp;

/**
 * The outcome of {@link ConfirmTotpSecretUseCase}, given as data so clients can tell the cases
 * apart.
 */
public sealed interface ConfirmTotpSecretResult {

  /** The secret is active now. */
  record Confirmed() implements ConfirmTotpSecretResult {}

  /** The code does not match the pending secret; a former secret stays in use. */
  record InvalidCode() implements ConfirmTotpSecretResult {}

  /** There is no pending secret: {@link GenerateTotpUrlUseCase} was not called first. */
  record NoPendingSecret() implements ConfirmTotpSecretResult {}
}
