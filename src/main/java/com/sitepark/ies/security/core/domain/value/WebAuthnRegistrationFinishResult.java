package com.sitepark.ies.security.core.domain.value;

import com.sitepark.ies.security.core.domain.entity.WebAuthnRegisteredCredential;

/**
 * The passkey a finished registration added.
 *
 * @param userId the user the passkey belongs to
 * @param credential the registered passkey
 */
public record WebAuthnRegistrationFinishResult(
    String userId, WebAuthnRegisteredCredential credential) {}
