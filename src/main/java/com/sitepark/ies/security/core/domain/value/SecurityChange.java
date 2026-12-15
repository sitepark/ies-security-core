package com.sitepark.ies.security.core.domain.value;

import java.time.Instant;
import java.util.Objects;
import org.jspecify.annotations.Nullable;

/**
 * A change of the login credentials or security settings of a user that the user is told about.
 *
 * @param userId the user whose account changed
 * @param occurredAt when the change was made
 * @param actor who made the change
 * @param detail the name of the passkey for passkey changes, otherwise {@code null}; never a secret
 */
public record SecurityChange(
    SecurityChangeType type,
    String userId,
    Instant occurredAt,
    SecurityChangeActor actor,
    @Nullable String detail) {

  public SecurityChange {
    Objects.requireNonNull(type, "type");
    Objects.requireNonNull(userId, "userId");
    Objects.requireNonNull(occurredAt, "occurredAt");
    Objects.requireNonNull(actor, "actor");
  }
}
