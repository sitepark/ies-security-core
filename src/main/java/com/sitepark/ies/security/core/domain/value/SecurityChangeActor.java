package com.sitepark.ies.security.core.domain.value;

/** Who made a {@link SecurityChange}. */
public enum SecurityChangeActor {
  /** The user whose account changed. */
  SELF,
  /** Someone else, with full access. */
  ADMINISTRATOR,
  /** A password recovery by e-mail code. */
  RECOVERY
}
