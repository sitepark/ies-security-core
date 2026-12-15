package com.sitepark.ies.security.core.domain.value;

import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.time.Instant;
import org.junit.jupiter.api.Test;

class SecurityChangeTest {

  private static final Instant NOW = Instant.EPOCH;

  @Test
  void testRequiresType() {
    assertThatThrownBy(() -> new SecurityChange(null, "7", NOW, SecurityChangeActor.SELF, null))
        .as("the type of the change is required")
        .isInstanceOf(NullPointerException.class);
  }

  @Test
  void testRequiresUserId() {
    assertThatThrownBy(
            () ->
                new SecurityChange(
                    SecurityChangeType.PASSWORD_CHANGED, null, NOW, SecurityChangeActor.SELF, null))
        .as("the user of the change is required")
        .isInstanceOf(NullPointerException.class);
  }

  @Test
  void testRequiresTime() {
    assertThatThrownBy(
            () ->
                new SecurityChange(
                    SecurityChangeType.PASSWORD_CHANGED, "7", null, SecurityChangeActor.SELF, null))
        .as("the time of the change is required")
        .isInstanceOf(NullPointerException.class);
  }

  @Test
  void testRequiresActor() {
    assertThatThrownBy(
            () -> new SecurityChange(SecurityChangeType.PASSWORD_CHANGED, "7", NOW, null, null))
        .as("the actor of the change is required")
        .isInstanceOf(NullPointerException.class);
  }
}
