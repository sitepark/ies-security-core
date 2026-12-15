package com.sitepark.ies.security.core.domain.entity;

import java.time.Instant;
import org.jspecify.annotations.Nullable;

/**
 * A passkey of a user.
 *
 * @param name the name the user gave the passkey; {@code null} if it has none, as for passkeys in a
 *     password manager, which are identified by their manager
 * @param aaguid the AAGUID of the authenticator that created the passkey, e.g. the password
 *     manager; {@code null} if it is unknown, as for passkeys registered before it was stored.
 *     Some authenticators send only zeros
 * @param lastUsedAt the time of the last successful login with the passkey; {@code null} if it
 *     was never used
 * @param backupEligible whether the passkey can be synced, as passkeys in a password manager are;
 *     {@code false} for device-bound ones such as security keys; {@code null} if it is unknown, as
 *     for passkeys registered before it was stored
 * @param lastUsedUserAgent the user agent of the last successful login; {@code null} if it was
 *     never used or the request had none
 */
public record WebAuthnRegisteredCredential(
    String id,
    @Nullable String name,
    Instant createdAt,
    @Nullable String aaguid,
    @Nullable Instant lastUsedAt,
    @Nullable String lastUsedUserAgent,
    @Nullable Boolean backupEligible) {}
