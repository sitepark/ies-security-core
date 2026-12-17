package com.sitepark.ies.security.core.domain.value;

import com.sitepark.ies.sharedkernel.email.EmailMessageThemeIdentifier;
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
 * @param theme theme of the e-mail that tells the user, as the GUI that made the change asks for;
 *     {@code null}: the default theme of the category, only a fallback
 */
public record SecurityChange(
    SecurityChangeType type,
    String userId,
    Instant occurredAt,
    SecurityChangeActor actor,
    @Nullable String detail,
    @Nullable EmailMessageThemeIdentifier theme) {

  /** A change without theme: the e-mail gets the default theme of its category. */
  public SecurityChange(
      SecurityChangeType type,
      String userId,
      Instant occurredAt,
      SecurityChangeActor actor,
      @Nullable String detail) {
    this(type, userId, occurredAt, actor, detail, null);
  }

  public SecurityChange {
    Objects.requireNonNull(type, "type");
    Objects.requireNonNull(userId, "userId");
    Objects.requireNonNull(occurredAt, "occurredAt");
    Objects.requireNonNull(actor, "actor");
  }
}
